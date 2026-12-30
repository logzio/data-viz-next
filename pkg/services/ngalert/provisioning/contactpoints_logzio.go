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

	// Compare the field as the notifier reads it (channels_config.NotifierValue) from the settings JSON
	// that is saved. Secrets are part of the settings here: saved holds them decrypted, incoming after
	// the merge of the [REDACTED] values.
	forms := func(cp apimodels.EmbeddedContactPoint, side string) func(string) string {
		raw, marshalErr := cp.Settings.MarshalJSON()
		return func(key string) string {
			value, err := channels_config.NotifierValue(raw, key)
			if marshalErr != nil || err != nil {
				value = fmt.Sprintf("\x00unreadable-%s", side) // counts as a change
			}
			return channels_config.FieldForms([]string{value}, nil)
		}
	}
	savedValue := forms(saved, "saved")
	incomingValue := forms(incoming, "incoming")
	changed := channels_config.ChangedProtectedFields(saved.Type, incoming.Type, savedValue, incomingValue)
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(kept)
	return channels_config.SecretReentryRequiredError{Integration: incoming.Name, ChangedFields: changed, KeptSecrets: kept}
}

// LOGZ.IO GRAFANA CHANGE :: End
