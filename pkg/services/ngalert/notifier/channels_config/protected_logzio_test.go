// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package channels_config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestChangedProtectedFields(t *testing.T) {
	values := func(m map[string]string) func(string) string {
		return func(key string) string { return m[key] }
	}

	t.Run("type change", func(t *testing.T) {
		require.Equal(t, []string{"type"}, ChangedProtectedFields("webhook", "slack", values(nil), values(nil)))
	})
	t.Run("protected fields changed, sorted", func(t *testing.T) {
		saved := values(map[string]string{"url": "a", "endpointUrl": "x"})
		incoming := values(map[string]string{"url": "b", "endpointUrl": "y"})
		require.Equal(t, []string{"endpointUrl", "url"}, ChangedProtectedFields("slack", "slack", saved, incoming))
	})
	t.Run("only non-protected fields changed", func(t *testing.T) {
		saved := values(map[string]string{"url": "a", "username": "x"})
		incoming := values(map[string]string{"url": "a", "username": "y"})
		require.Empty(t, ChangedProtectedFields("webhook", "webhook", saved, incoming))
	})
	t.Run("type without protected fields", func(t *testing.T) {
		require.Empty(t, ChangedProtectedFields("email", "email", values(map[string]string{"addresses": "a"}), values(map[string]string{"addresses": "b"})))
	})
	t.Run("logzio_opsgenie apiUrl is protected", func(t *testing.T) {
		require.Equal(t, []string{"apiUrl"}, GetProtectedFieldsForContactPointType("logzio_opsgenie"))
	})
	t.Run("field forms ignore order but not values", func(t *testing.T) {
		require.Equal(t, FieldForms([]string{"a", "b"}, nil), FieldForms([]string{"b", "a"}, nil))
		require.NotEqual(t, FieldForms([]string{"a"}, nil), FieldForms([]string{"a", "b"}, nil))
		require.NotEqual(t, FieldForms([]string{"a"}, nil), FieldForms(nil, []string{"a"}))
		require.Equal(t, FieldForms(nil, nil), FieldForms([]string{""}, []string{""}), "empty counts as missing")
	})
	t.Run("keys ignoring letter case", func(t *testing.T) {
		keys := KeysFold(map[string]int{"url": 1, "URL": 2, "Url": 3, "urls": 4}, "url")
		require.ElementsMatch(t, []string{"url", "URL", "Url"}, keys)
	})
	t.Run("error message", func(t *testing.T) {
		err := SecretReentryRequiredError{Integration: "ops", ChangedFields: []string{"url"}, KeptSecrets: []string{"password", "token"}}
		require.Equal(t, `integration "ops": url changed, so the saved secret fields password, token must be entered again`, err.Error())
	})
}

// LOGZ.IO GRAFANA CHANGE :: End
