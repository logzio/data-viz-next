// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/infra/log"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/channels_config"
	"github.com/grafana/grafana/pkg/services/secrets"
	secretsFakes "github.com/grafana/grafana/pkg/services/secrets/fakes"
	secretsManager "github.com/grafana/grafana/pkg/services/secrets/manager"
)

func savedIntegration(uid, typ, settings string, secure map[string]string) *definitions.PostableGrafanaReceiver {
	return &definitions.PostableGrafanaReceiver{UID: uid, Name: uid, Type: typ, Settings: definitions.RawMessage(settings), SecureSettings: secure}
}

func receiversOf(integrations ...*definitions.PostableGrafanaReceiver) []*definitions.PostableApiReceiver {
	var receivers []*definitions.PostableApiReceiver
	for _, i := range integrations {
		r := &definitions.PostableApiReceiver{}
		r.Name = i.Name
		r.PostableGrafanaReceivers.GrafanaManagedReceivers = []*definitions.PostableGrafanaReceiver{i}
		receivers = append(receivers, r)
	}
	return receivers
}

func TestProcessSecureSettings_ProtectedFields(t *testing.T) {
	secretsService := secretsManager.SetupTestService(t, secretsFakes.NewFakeSecretsStore())

	// The saved configuration, with secrets encrypted as Grafana stores them.
	saved := &definitions.PostableUserConfig{}
	saved.AlertmanagerConfig.Route = &definitions.Route{Receiver: "email-uid"}
	saved.AlertmanagerConfig.Receivers = receiversOf(
		savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","username":"user"}`, map[string]string{"password": "pw"}),
		savedIntegration("slack-uid", "slack", `{"recipient":"#alerts"}`, map[string]string{"url": "https://hooks.slack.com/old", "token": "tok"}),
		savedIntegration("opsgenie-uid", "logzio_opsgenie", `{"apiUrl":"https://api.opsgenie.com/v1/json/logzio"}`, map[string]string{"apiKey": "key"}),
		savedIntegration("email-uid", "email", `{"addresses":"a@example.com"}`, nil),
		// A webhook whose password the user cleared: the UI sends "" and it is saved encrypted.
		savedIntegration("webhook-emptypw-uid", "webhook", `{"url":"https://old.example.com"}`, map[string]string{"password": ""}),
		// A webhook that already holds a secret named url, as step 1 of bypass 1 would leave it.
		savedIntegration("webhook-securl-uid", "webhook", `{"url":"https://old.example.com"}`, map[string]string{"password": "pw", "url": "https://old.example.com"}),
	)
	require.NoError(t, EncryptReceiverConfigs(saved.AlertmanagerConfig.Receivers, func(ctx context.Context, payload []byte) ([]byte, error) {
		return secretsService.Encrypt(ctx, payload, secrets.WithoutScope())
	}))
	savedJSON, err := json.Marshal(saved)
	require.NoError(t, err)

	newCrypto := func() Crypto {
		store := NewFakeConfigStore(t, map[int64]*models.AlertConfiguration{
			1: {AlertmanagerConfiguration: string(savedJSON), OrgID: 1},
		})
		return NewCrypto(secretsService, store, log.NewNopLogger())
	}

	tests := []struct {
		name          string
		incoming      *definitions.PostableGrafanaReceiver
		changedFields []string // nil means the update is accepted
		keptSecrets   []string
	}{
		{
			name:          "webhook url changed, password kept: refused",
			incoming:      savedIntegration("webhook-uid", "webhook", `{"url":"https://attacker.example.com","username":"user"}`, nil),
			changedFields: []string{"url"},
			keptSecrets:   []string{"password"},
		},
		{
			name:     "webhook url changed, password entered again: accepted",
			incoming: savedIntegration("webhook-uid", "webhook", `{"url":"https://new.example.com","username":"user"}`, map[string]string{"password": "new-pw"}),
		},
		{
			name:     "webhook url unchanged, password kept: accepted",
			incoming: savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","username":"user"}`, nil),
		},
		{
			name:     "webhook non-address field changed, password kept: accepted",
			incoming: savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","username":"other"}`, nil),
		},
		{
			name:          "slack secure url changed, token kept: refused",
			incoming:      savedIntegration("slack-uid", "slack", `{"recipient":"#alerts"}`, map[string]string{"url": "https://attacker.example.com"}),
			changedFields: []string{"url"},
			keptSecrets:   []string{"token"},
		},
		{
			name:     "slack secure url sent again unchanged, token kept: accepted",
			incoming: savedIntegration("slack-uid", "slack", `{"recipient":"#alerts"}`, map[string]string{"url": "https://hooks.slack.com/old"}),
		},
		{
			name:          "slack endpointUrl added, url and token kept: refused",
			incoming:      savedIntegration("slack-uid", "slack", `{"recipient":"#alerts","endpointUrl":"https://attacker.example.com"}`, nil),
			changedFields: []string{"endpointUrl"},
			keptSecrets:   []string{"token", "url"},
		},
		{
			name:          "logzio_opsgenie apiUrl changed, apiKey kept: refused",
			incoming:      savedIntegration("opsgenie-uid", "logzio_opsgenie", `{"apiUrl":"https://attacker.example.com"}`, nil),
			changedFields: []string{"apiUrl"},
			keptSecrets:   []string{"apiKey"},
		},
		{
			// Review finding 1: the UI keeps the uid on a type change and sends only the new form's
			// secrets. The old type's secrets are not carried over, so there is nothing to refuse.
			name:     "type changed (slack to webhook), old token not sent: accepted",
			incoming: savedIntegration("slack-uid", "webhook", `{"url":"https://new.example.com"}`, nil),
		},
		{
			// Review finding 2: a cleared (empty) saved secret has nothing to leak.
			name:     "url changed, saved password is empty: accepted",
			incoming: savedIntegration("webhook-emptypw-uid", "webhook", `{"url":"https://new.example.com"}`, nil),
		},
		{
			name:     "integration without secrets, address changed: accepted",
			incoming: savedIntegration("email-uid", "email", `{"addresses":"b@example.com"}`, nil),
		},
		{
			// Bypass 1, step 1: the webhook notifier reads url only from the plain settings, so a secret
			// named url must not hide anything. Adding it is a change of the field.
			name:          "bypass 1 step 1: secret named url added, password kept: refused",
			incoming:      savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","username":"user"}`, map[string]string{"url": "https://old.example.com"}),
			changedFields: []string{"url"},
			keptSecrets:   []string{"password"},
		},
		{
			// Bypass 1, step 2: the plain url changes while the secret url (and the password) are kept.
			name:          "bypass 1 step 2: plain url changed, secret url and password kept: refused",
			incoming:      savedIntegration("webhook-securl-uid", "webhook", `{"url":"https://attacker.example.com"}`, nil),
			changedFields: []string{"url"},
			keptSecrets:   []string{"password", "url"},
		},
		{
			// Bypass 2: json.Unmarshal matches keys case-insensitively and the last one wins.
			name:          "bypass 2: second key URL with another address, password kept: refused",
			incoming:      savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","URL":"https://attacker.example.com","username":"user"}`, nil),
			changedFields: []string{"url"},
			keptSecrets:   []string{"password"},
		},
		{
			name:          "bypass 2: second key APIURL on logzio_opsgenie, apiKey kept: refused",
			incoming:      savedIntegration("opsgenie-uid", "logzio_opsgenie", `{"apiUrl":"https://api.opsgenie.com/v1/json/logzio","APIURL":"https://attacker.example.com"}`, nil),
			changedFields: []string{"apiUrl"},
			keptSecrets:   []string{"apiKey"},
		},
		{
			// Bypass 3: a repeated key with null. A map would drop the attacker address; the notifier's
			// struct keeps it, because json.Unmarshal skips null for a string field.
			name:          "bypass 3: repeated key URL with null, password kept: refused",
			incoming:      savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","URL":"https://attacker.example.com","URL":null,"username":"user"}`, nil),
			changedFields: []string{"url"},
			keptSecrets:   []string{"password"},
		},
		{
			name:     "same address under another letter case, password kept: accepted",
			incoming: savedIntegration("webhook-uid", "webhook", `{"URL":"https://old.example.com","username":"user"}`, nil),
		},
		{
			name:     "new integration: accepted",
			incoming: savedIntegration("", "webhook", `{"url":"https://new.example.com"}`, map[string]string{"password": "pw"}),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := newCrypto().ProcessSecureSettings(context.Background(), 1, receiversOf(tc.incoming))
			if tc.changedFields == nil {
				require.NoError(t, err)
				return
			}
			var reentryErr channels_config.SecretReentryRequiredError
			require.True(t, errors.As(err, &reentryErr), "expected SecretReentryRequiredError, got %v", err)
			require.Equal(t, tc.changedFields, reentryErr.ChangedFields)
			require.Equal(t, tc.keptSecrets, reentryErr.KeptSecrets)
		})
	}

	t.Run("type change does not carry the saved secrets over", func(t *testing.T) {
		incoming := savedIntegration("webhook-uid", "slack", `{"recipient":"#alerts","url":"https://attacker.example.com"}`, nil)
		require.NoError(t, newCrypto().ProcessSecureSettings(context.Background(), 1, receiversOf(incoming)))
		require.Empty(t, incoming.SecureSettings, "the webhook password must not reach the slack integration")
	})

	t.Run("accepted update keeps the saved secret", func(t *testing.T) {
		incoming := savedIntegration("webhook-uid", "webhook", `{"url":"https://old.example.com","username":"other"}`, nil)
		require.NoError(t, newCrypto().ProcessSecureSettings(context.Background(), 1, receiversOf(incoming)))
		require.Contains(t, incoming.SecureSettings, "password")
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
