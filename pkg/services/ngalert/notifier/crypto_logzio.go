// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package notifier

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/grafana/grafana/pkg/services/ngalert/api/tooling/definitions"
	"github.com/grafana/grafana/pkg/services/ngalert/notifier/channels_config"
)

// checkProtectedFields refuses an update of a saved integration that changes where notifications are
// sent (a protected field such as url) while it keeps saved secrets that the request did not send again.
// Without this, Grafana would send the saved secrets to the new address.
// incoming must already have its secure settings encrypted, as ProcessSecureSettings does.
func (c *alertmanagerCrypto) checkProtectedFields(incoming, saved *definitions.PostableGrafanaReceiver) error {
	var kept []string
	for key := range saved.SecureSettings {
		if _, ok := incoming.SecureSettings[key]; !ok {
			kept = append(kept, key)
		}
	}
	if len(kept) == 0 {
		return nil
	}

	savedSettings := settingsMap(saved.Settings)
	incomingSettings := settingsMap(incoming.Settings)

	// Both functions return every form of the field (channels_config.FieldForms): the plain values and
	// the secret values, under any letter case of the key. The incoming secrets include the saved ones
	// that the request did not send again, because LoadSecureSettings keeps them.
	plainValues := func(settings map[string]any, key string) []string {
		var values []string
		for _, k := range channels_config.KeysFold(settings, key) {
			values = append(values, settingString(settings, k))
		}
		return values
	}
	savedValue := func(key string) string {
		var secure []string
		for _, k := range channels_config.KeysFold(saved.SecureSettings, key) {
			secure = append(secure, c.decryptedOrMarker(saved, k, "saved"))
		}
		return channels_config.FieldForms(plainValues(savedSettings, key), secure)
	}
	incomingValue := func(key string) string {
		var secure []string
		for _, k := range channels_config.KeysFold(incoming.SecureSettings, key) {
			secure = append(secure, c.decryptedOrMarker(incoming, k, "incoming"))
		}
		for _, k := range channels_config.KeysFold(saved.SecureSettings, key) {
			if _, sent := incoming.SecureSettings[k]; !sent {
				secure = append(secure, c.decryptedOrMarker(saved, k, "saved")) // kept from the saved integration
			}
		}
		return channels_config.FieldForms(plainValues(incomingSettings, key), secure)
	}

	changed := channels_config.ChangedProtectedFields(saved.Type, incoming.Type, savedValue, incomingValue)
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(kept)
	name := incoming.Name
	if name == "" {
		name = incoming.UID
	}
	return channels_config.SecretReentryRequiredError{Integration: name, ChangedFields: changed, KeptSecrets: kept}
}

// decryptedOrMarker returns the decrypted secret. If it cannot be decrypted, it returns a marker that
// differs between the saved and the incoming side, so the field counts as changed.
func (c *alertmanagerCrypto) decryptedOrMarker(r *definitions.PostableGrafanaReceiver, key, side string) string {
	value, err := c.getDecryptedSecret(r, key)
	if err != nil {
		return fmt.Sprintf("\x00undecryptable-%s", side)
	}
	return value
}

func settingsMap(raw definitions.RawMessage) map[string]any {
	m := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}

func settingString(settings map[string]any, key string) string {
	switch v := settings[key].(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		return fmt.Sprint(v)
	}
}

// LOGZ.IO GRAFANA CHANGE :: End
