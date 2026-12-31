// LOGZ.IO GRAFANA CHANGE :: APPZ-4222 - re-enter secrets when a contact point address changes (CVE-2025-12141)
package channels_config

import (
	"encoding/json"
	"fmt"
	"reflect"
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

// FieldForms encodes every form of a protected field, for comparison: the plain value as the notifier
// reads it (see NotifierValue) and the secret values under any letter case of the key (see KeysFold).
// Comparing all forms does not depend on whether a notifier reads the field from the secrets (slack url)
// or only from the plain settings (webhook url): a change of any form counts as a change. Empty values
// are left out, as the notifiers treat an empty value like a missing one.
func FieldForms(plain, secure []string) string {
	nonEmpty := func(values []string) []string {
		out := []string{}
		for _, v := range values {
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	p := nonEmpty(plain)
	s := nonEmpty(secure)
	sort.Strings(p)
	sort.Strings(s)
	b, _ := json.Marshal(struct{ Plain, Secure []string }{p, s})
	return string(b)
}

// NotifierValue returns a top-level string setting the way a notifier reads it. The notifiers decode
// their settings with json.Unmarshal into a struct, which matches keys ignoring letter case, lets the
// last key win and skips null. Decoding into a one-field struct with the same json tag gives exactly
// that value, whatever the request does with letter case, repeated keys or null. Reading the settings
// into a map instead would differ: there a repeated key with null removes the value.
func NotifierValue(settings []byte, key string) (string, error) {
	if len(settings) == 0 {
		return "", nil
	}
	t := reflect.StructOf([]reflect.StructField{{
		Name: "Value",
		Type: reflect.TypeOf(""),
		Tag:  reflect.StructTag(fmt.Sprintf(`json:%q`, key)),
	}})
	v := reflect.New(t)
	if err := json.Unmarshal(settings, v.Interface()); err != nil {
		return "", err
	}
	return v.Elem().Field(0).String(), nil
}

// KeysFold returns the keys of m that are equal to key, ignoring letter case.
func KeysFold[V any](m map[string]V, key string) []string {
	var keys []string
	for k := range m {
		if strings.EqualFold(k, key) {
			keys = append(keys, k)
		}
	}
	return keys
}

// ChangedProtectedFields returns the protected fields whose value differs between the saved and the
// incoming integration, sorted. A change of type counts as a change of "type". The value functions
// return the FieldForms of a field.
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
