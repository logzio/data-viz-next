// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package provisioning

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/components/simplejson"
	"github.com/grafana/grafana/pkg/infra/db"
	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/models"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/channels_config"
	"github.com/grafana/grafana/pkg/services/secrets/database"
	"github.com/grafana/grafana/pkg/services/secrets/manager"
)

func TestUpdateContactPoint_ProtectedFields(t *testing.T) {
	secretsService := manager.SetupTestService(t, database.ProvideSecretsStore(db.InitTestDB(t)))

	settings := func(t *testing.T, s string) *simplejson.Json {
		j, err := simplejson.NewJson([]byte(s))
		require.NoError(t, err)
		return j
	}
	// createWebhook saves a webhook contact point with a password and returns its UID.
	createWebhook := func(t *testing.T, sut *ContactPointService) string {
		cp, err := sut.CreateContactPoint(context.Background(), 1, definitions.EmbeddedContactPoint{
			Name:     "webhook receiver",
			Type:     "webhook",
			Settings: settings(t, `{"url":"https://old.example.com","username":"user","password":"pw"}`),
		}, models.ProvenanceAPI)
		require.NoError(t, err)
		return cp.UID
	}
	update := func(t *testing.T, sut *ContactPointService, uid, typ, name, s string) error {
		return sut.UpdateContactPoint(context.Background(), 1, definitions.EmbeddedContactPoint{
			UID: uid, Name: name, Type: typ, Settings: settings(t, s),
		}, models.ProvenanceAPI)
	}

	t.Run("webhook url changed, password kept: refused", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		err := update(t, sut, uid, "webhook", "webhook receiver",
			`{"url":"https://attacker.example.com","username":"user","password":"[REDACTED]"}`)

		require.ErrorIs(t, err, ErrValidation)
		require.ErrorContains(t, err, "url changed, so the saved secret fields password must be entered again")
	})

	t.Run("webhook url changed, password entered again: accepted", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		require.NoError(t, update(t, sut, uid, "webhook", "webhook receiver",
			`{"url":"https://new.example.com","username":"user","password":"new-pw"}`))
	})

	t.Run("webhook url unchanged, password kept: accepted", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		require.NoError(t, update(t, sut, uid, "webhook", "webhook receiver",
			`{"url":"https://old.example.com","username":"other","password":"[REDACTED]"}`))
	})

	t.Run("webhook url changed, password removed: accepted", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		require.NoError(t, update(t, sut, uid, "webhook", "webhook receiver",
			`{"url":"https://new.example.com","username":"user"}`))
	})

	t.Run("only key URL with another address, password kept: refused", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		err := update(t, sut, uid, "webhook", "webhook receiver",
			`{"URL":"https://attacker.example.com","username":"user","password":"[REDACTED]"}`)

		require.ErrorIs(t, err, ErrValidation)
		require.ErrorContains(t, err, "url changed")
	})

	t.Run("second key URL next to url: accepted, and the notifier still reads the old address", func(t *testing.T) {
		// Provisioning saves the settings re-encoded from a map, with sorted keys, so url comes after URL
		// and is the value the notifier reads. The attacker address is never used.
		sut := createContactPointServiceSut(t, secretsService)
		uid := createWebhook(t, sut)

		require.NoError(t, update(t, sut, uid, "webhook", "webhook receiver",
			`{"url":"https://old.example.com","URL":"https://attacker.example.com","username":"user","password":"[REDACTED]"}`))

		saved, err := sut.getContactPointDecrypted(context.Background(), 1, uid)
		require.NoError(t, err)
		raw, err := saved.Settings.MarshalJSON()
		require.NoError(t, err)
		got, err := channels_config.NotifierValue(raw, "url")
		require.NoError(t, err)
		require.Equal(t, "https://old.example.com", got)
	})

	t.Run("slack endpointUrl added, secure url kept: refused", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)

		err := update(t, sut, "UID2", "slack", "slack receiver",
			`{"recipient":"#alerts","url":"[REDACTED]","endpointUrl":"https://attacker.example.com"}`)

		require.ErrorIs(t, err, ErrValidation)
		require.ErrorContains(t, err, "endpointUrl changed")
	})

	t.Run("slack secure url changed: accepted, as the url is the only secret", func(t *testing.T) {
		sut := createContactPointServiceSut(t, secretsService)

		require.NoError(t, update(t, sut, "UID2", "slack", "slack receiver",
			`{"recipient":"#alerts","url":"https://hooks.slack.com/new"}`))
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
