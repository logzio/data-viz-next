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

	// Both functions return the value the notifier uses: a secure setting wins over a plain one.
	savedValue := func(key string) string {
		if _, ok := saved.SecureSettings[key]; ok {
			return c.decryptedOrMarker(saved, key, "saved")
		}
		return settingString(savedSettings, key)
	}
	incomingValue := func(key string) string {
		if _, ok := incoming.SecureSettings[key]; ok {
			return c.decryptedOrMarker(incoming, key, "incoming")
		}
		if _, ok := saved.SecureSettings[key]; ok {
			return c.decryptedOrMarker(saved, key, "saved") // kept from the saved integration
		}
		return settingString(incomingSettings, key)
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
