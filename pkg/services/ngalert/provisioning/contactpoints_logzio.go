// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package provisioning

import (
	"fmt"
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

	// Compare every form of the field (channels_config.FieldForms): the values under any letter case of
	// the key, as the notifiers read the settings with json.Unmarshal, which ignores letter case.
	// Secrets are part of the settings here: saved holds them decrypted, incoming after the merge.
	forms := func(cp apimodels.EmbeddedContactPoint) func(string) string {
		settings := cp.Settings.MustMap()
		return func(key string) string {
			var values []string
			for _, k := range channels_config.KeysFold(settings, key) {
				values = append(values, fmt.Sprint(settings[k]))
			}
			return channels_config.FieldForms(values, nil)
		}
	}
	savedValue := forms(saved)
	incomingValue := forms(incoming)
	changed := channels_config.ChangedProtectedFields(saved.Type, incoming.Type, savedValue, incomingValue)
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(kept)
	return channels_config.SecretReentryRequiredError{Integration: incoming.Name, ChangedFields: changed, KeptSecrets: kept}
}

// LOGZ.IO GRAFANA CHANGE :: End
