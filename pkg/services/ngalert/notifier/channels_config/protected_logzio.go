// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package channels_config

import (
	"fmt"
	"sort"
	"strings"
)

// protectedFields lists, per notifier type, the settings that decide where a notification is sent.
// If one of them changes, the saved secrets of that integration must not be reused: otherwise they
// would be sent to the new address. The list is taken from the upstream fix (grafana/grafana#115409,
// the "Protected: true" options), plus logzio_opsgenie, whose apiUrl the API accepts.
var protectedFields = map[string][]string{
	"dingding":                {"url"},
	"discord":                 {"url"},
	"googlechat":              {"url"},
	"jira":                    {"api_url"},
	"kafka":                   {"kafkaRestProxy"},
	"logzio_opsgenie":         {"apiUrl"},
	"mqtt":                    {"brokerUrl"},
	"oncall":                  {"url"},
	"opsgenie":                {"apiUrl"},
	"pagerduty":               {"url"},
	"prometheus-alertmanager": {"url"},
	"sensugo":                 {"url"},
	"slack":                   {"url", "endpointUrl"},
	"teams":                   {"url"},
	"victorops":               {"url"},
	"webex":                   {"api_url"},
	"webhook":                 {"url"},
	"wecom":                   {"url"},
}

// GetProtectedFieldsForContactPointType returns the address settings of the given notifier type.
func GetProtectedFieldsForContactPointType(contactPointType string) []string {
	return protectedFields[contactPointType]
}

// ChangedProtectedFields returns the protected fields whose value differs between the saved and the
// incoming integration, sorted. A change of type counts as a change of "type". The value functions
// return a setting's plain value, from the settings or, for secure fields, the decrypted secret.
func ChangedProtectedFields(savedType, incomingType string, savedValue, incomingValue func(key string) string) []string {
	if savedType != incomingType {
		return []string{"type"}
	}
	var changed []string
	for _, key := range protectedFields[incomingType] {
		if savedValue(key) != incomingValue(key) {
			changed = append(changed, key)
		}
	}
	sort.Strings(changed)
	return changed
}

// SecretReentryRequiredError is returned when an update changes an address of an integration but
// keeps saved secrets. The caller must send the secrets again.
type SecretReentryRequiredError struct {
	Integration   string
	ChangedFields []string
	KeptSecrets   []string
}

func (e SecretReentryRequiredError) Error() string {
	return fmt.Sprintf("integration %q: %s changed, so the saved secret fields %s must be entered again",
		e.Integration, strings.Join(e.ChangedFields, ", "), strings.Join(e.KeptSecrets, ", "))
}

// LOGZ.IO GRAFANA CHANGE :: End
