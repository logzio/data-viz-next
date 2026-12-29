// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package provisioning

import (
	"sort"

	apimodels "github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/channels_config"
)

// checkProtectedFields refuses an update that changes where notifications are sent (a protected field
// such as url) while it keeps saved secrets ([REDACTED] in the request). Without this, Grafana would
// send the saved secrets to the new address. saved holds decrypted settings; incoming holds the
// settings after the [REDACTED] values were replaced with the saved ones.
func checkProtectedFields(saved, incoming apimodels.EmbeddedContactPoint, keptSecrets []string) error {
	var kept []string
	for _, key := range keptSecrets {
		if saved.Settings.Get(key).MustString() != "" {
			kept = append(kept, key)
		}
	}
	if len(kept) == 0 {
		return nil
	}

	savedValue := func(key string) string { return saved.Settings.Get(key).MustString() }
	incomingValue := func(key string) string { return incoming.Settings.Get(key).MustString() }
	changed := channels_config.ChangedProtectedFields(saved.Type, incoming.Type, savedValue, incomingValue)
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(kept)
	return channels_config.SecretReentryRequiredError{Integration: incoming.Name, ChangedFields: changed, KeptSecrets: kept}
}

// LOGZ.IO GRAFANA CHANGE :: End
