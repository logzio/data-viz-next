// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - shared secret on the proxy login
package clients

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/services/authn"
	"github.com/grafana/grafana/pkg/services/authn/authntest"
	"github.com/grafana/grafana/pkg/setting"
)

const testLoginHeader = "X-Logz-Grafana-Token"

func newLogzioProxy(t *testing.T, secret string, required bool, cache *fakeCache, calledWith *string) *Proxy {
	t.Helper()
	cfg := setting.NewCfg()
	cfg.AuthProxyHeaderName = testLoginHeader
	cfg.AuthProxyLogzioSecret = secret
	cfg.AuthProxyLogzioSecretRequired = required
	client := authntest.MockProxyClient{AuthenticateProxyFunc: func(_ context.Context, _ *authn.Request, username string, _ map[string]string) (*authn.Identity, error) {
		*calledWith = username
		return &authn.Identity{ID: authn.NamespacedID(authn.NamespaceUser, 7)}, nil
	}}
	p, err := ProvideProxy(cfg, cache, client)
	require.NoError(t, err)
	return p
}

func proxyRequest(headers map[string]string) *authn.Request {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	return &authn.Request{HTTPRequest: &http.Request{Header: h, RemoteAddr: "10.0.0.1:1234"}}
}

func TestProxy_LogzioSecret(t *testing.T) {
	const secret = "s3cr3t-value"
	tests := []struct {
		name     string
		secret   string
		required bool
		headers  map[string]string
		accepted bool
	}{
		{name: "required, header with the secret: accepted", secret: secret, required: true,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: secret}, accepted: true},
		{name: "required, no secret header: refused", secret: secret, required: true,
			headers: map[string]string{testLoginHeader: "user1"}},
		{name: "required, wrong secret: refused", secret: secret, required: true,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: "wrong"}},
		{name: "required, secret with extra text: refused", secret: secret, required: true,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: secret + "x"}},
		{name: "required, empty secret header: refused", secret: secret, required: true,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: ""}},
		{name: "required but no secret configured: refused (fail closed)", secret: "", required: true,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: ""}},
		{name: "not required, secret configured, no header: accepted (rollout)", secret: secret, required: false,
			headers: map[string]string{testLoginHeader: "user1"}, accepted: true},
		{name: "not required, wrong secret: accepted (rollout)", secret: secret, required: false,
			headers: map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: "wrong"}, accepted: true},
		{name: "not required, no secret configured: accepted", secret: "", required: false,
			headers: map[string]string{testLoginHeader: "user1"}, accepted: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := ""
			p := newLogzioProxy(t, tt.secret, tt.required, &fakeCache{data: map[string][]byte{}, expectedErr: errors.New("miss")}, &called)

			identity, err := p.Authenticate(context.Background(), proxyRequest(tt.headers))
			if tt.accepted {
				require.NoError(t, err)
				require.NotNil(t, identity)
				assert.Equal(t, "user1", called)
				return
			}
			require.ErrorIs(t, err, errInvalidLogzioProxySecret)
			assert.Nil(t, identity)
			assert.Empty(t, called, "the proxy clients must not run without the secret")
		})
	}
}

// A cached proxy login must not skip the secret check: the cache is keyed by the login only.
func TestProxy_LogzioSecret_BeforeCache(t *testing.T) {
	const secret = "s3cr3t-value"
	key, ok := getProxyCacheKey("user1", map[string]string{})
	require.True(t, ok)

	t.Run("cached login without the secret: refused", func(t *testing.T) {
		called := ""
		p := newLogzioProxy(t, secret, true, &fakeCache{data: map[string][]byte{key: []byte("42")}}, &called)

		identity, err := p.Authenticate(context.Background(), proxyRequest(map[string]string{testLoginHeader: "user1"}))
		require.ErrorIs(t, err, errInvalidLogzioProxySecret)
		assert.Nil(t, identity)
	})

	t.Run("cached login with the secret: accepted from the cache", func(t *testing.T) {
		called := ""
		p := newLogzioProxy(t, secret, true, &fakeCache{data: map[string][]byte{key: []byte("42")}}, &called)

		identity, err := p.Authenticate(context.Background(), proxyRequest(map[string]string{testLoginHeader: "user1", LogzioProxySecretHeader: secret}))
		require.NoError(t, err)
		assert.Equal(t, authn.NamespacedID(authn.NamespaceUser, 42), identity.ID)
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
