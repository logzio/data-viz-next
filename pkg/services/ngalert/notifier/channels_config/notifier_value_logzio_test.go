// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package channels_config

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/grafana/alerting/receivers/logzio_opsgenie"
	"github.com/grafana/alerting/receivers/opsgenie"
	"github.com/grafana/alerting/receivers/slack"
	"github.com/grafana/alerting/receivers/webhook"
	"github.com/stretchr/testify/require"
)

// Payloads that read differently as a map and as a struct: letter case, repeated keys and null.
var trickyPayloads = []struct {
	name     string
	template string // %[1]s is the protected key, %[2]s the same key in other letter case
	want     string
}{
	{name: "plain", template: `{"%[1]s":"https://a.example.com"}`, want: "https://a.example.com"},
	{name: "other letter case", template: `{"%[2]s":"https://a.example.com"}`, want: "https://a.example.com"},
	{name: "second key with other case wins", template: `{"%[1]s":"https://a.example.com","%[2]s":"https://b.example.com"}`, want: "https://b.example.com"},
	{name: "repeated key with null keeps the last value", template: `{"%[1]s":"https://a.example.com","%[2]s":"https://b.example.com","%[2]s":null}`, want: "https://b.example.com"},
	{name: "repeated exact key", template: `{"%[1]s":"https://a.example.com","%[1]s":"https://b.example.com"}`, want: "https://b.example.com"},
	{name: "null only after a value", template: `{"%[1]s":"https://a.example.com","%[1]s":null}`, want: "https://a.example.com"},
}

func payload(template, key, other string) []byte {
	return []byte(fmt.Sprintf(template, key, other))
}

func TestNotifierValue(t *testing.T) {
	for _, tc := range trickyPayloads {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NotifierValue(payload(tc.template, "url", "URL"), "url")
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
	t.Run("missing", func(t *testing.T) {
		got, err := NotifierValue([]byte(`{"other":"x"}`), "url")
		require.NoError(t, err)
		require.Empty(t, got)
	})
	t.Run("not a string is an error", func(t *testing.T) {
		_, err := NotifierValue([]byte(`{"url":1}`), "url")
		require.Error(t, err)
	})
}

// TestNotifierValueParity checks that NotifierValue reads each tricky payload exactly as the real
// notifier configurations of our alerting library do.
func TestNotifierValueParity(t *testing.T) {
	decrypt := func(key, fallback string) string {
		if key == "apiKey" {
			return "key"
		}
		return fallback
	}
	notifiers := []struct {
		name, key, other string
		read             func(raw json.RawMessage) (string, error)
	}{
		{"webhook url", "url", "URL", func(raw json.RawMessage) (string, error) {
			c, err := webhook.NewConfig(raw, decrypt)
			return c.URL, err
		}},
		{"slack endpointUrl", "endpointUrl", "ENDPOINTURL", func(raw json.RawMessage) (string, error) {
			c, err := slack.NewConfig(append(raw[:len(raw)-1:len(raw)-1], []byte(`,"recipient":"#a","token":"t"}`)...), decrypt)
			return c.EndpointURL, err
		}},
		{"opsgenie apiUrl", "apiUrl", "APIURL", func(raw json.RawMessage) (string, error) {
			c, err := opsgenie.NewConfig(raw, decrypt)
			return c.APIUrl, err
		}},
		{"logzio_opsgenie apiUrl", "apiUrl", "APIURL", func(raw json.RawMessage) (string, error) {
			c, err := logzio_opsgenie.NewConfig(raw, decrypt)
			return c.APIUrl, err
		}},
	}
	for _, n := range notifiers {
		for _, tc := range trickyPayloads {
			t.Run(n.name+": "+tc.name, func(t *testing.T) {
				raw := payload(tc.template, n.key, n.other)
				want, err := n.read(raw)
				require.NoError(t, err)
				got, err := NotifierValue(raw, n.key)
				require.NoError(t, err)
				require.Equal(t, want, got)
				require.Equal(t, tc.want, got)
			})
		}
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
