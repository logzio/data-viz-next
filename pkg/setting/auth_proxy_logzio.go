// LOGZ.IO GRAFANA CHANGE :: APPZ-4168 - shared secret on the proxy login
package setting

// AuthProxyLogzioSecretHeader carries the shared secret that grafana-gateway sends with the auth proxy header.
// It is defined here so that both the auth proxy client and the list of headers stripped before forwarding a
// request to a data source or plugin can use it.
const AuthProxyLogzioSecretHeader = "X-Logz-Grafana-Proxy-Secret"

// LOGZ.IO GRAFANA CHANGE :: End
