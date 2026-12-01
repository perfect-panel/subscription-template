// check-clash.sh overlays this test into the backend's real render package.
package render

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestClashMihomo(t *testing.T) {
	template, err := os.ReadFile(os.Getenv("MIHOMO_TEMPLATE"))
	if err != nil {
		t.Fatal(err)
	}
	home := os.Getenv("MIHOMO_HOME")
	if home == "" {
		home = t.TempDir()
	}
	const uuid = "c7b2eeb6-8294-4e14-8e4c-123000000678"
	const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	key := base64.RawURLEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	proxies := []Proxy{
		{Name: "TUIC", Type: "tuic", ServerKey: "unused", Version: 5, Heartbeat: 15, ALPN: []string{"h3"}},
		{Name: "Mieru", Type: "mieru", Network: "udp", Multiplex: "middle", TrafficPattern: "GgQIARAK"},
		{Name: "SSR", Type: "shadowsocksr", ServerKey: "key: #literal", Method: "aes-256-cfb", SSRProtocol: "auth_aes128_sha1", Obfs: "http_simple", Transport: "tcp"},
		{Name: "TLS", Type: "anytls", Security: "tls", SNI: "tls.example", ALPN: []string{"h2"}, CertPinSHA256: pin},
		{Name: "HY2", Type: "hysteria", HopPorts: "10000-10010,20000", HopInterval: 15, Obfs: "salamander", ObfsPassword: "yes: #literal", DownMbps: 50},
		{Name: "SS2022", Type: "shadowsocks", Method: "2022-blake3-aes-128-gcm", ServerKey: "0123456789abcdef"},
		{Name: "SS plugin", Type: "shadowsocks", Method: "aes-128-gcm", Plugin: "v2ray-plugin", UoT: true, UoTVersion: 2, CertPinSHA256: pin, Fingerprint: "chrome",
			PluginOptions: map[string]any{"mode": "websocket", "tls": true, "host": "ws.example", "fingerprint": "chrome", "skip-cert-verify": true}},
		{Name: "Snell5", Type: "snell", Version: 5, Obfs: "tls"},
		{Name: "Snell6", Type: "snell", Version: 6, Mode: "default"},
		{Name: "VMess REALITY", Type: "vmess", Security: "reality", SNI: "tls.example", RealityPublicKey: key, RealityShortId: "00000001", Fingerprint: "chrome"},
		{Name: "Encryption", Type: "vless", Encryption: "mlkem768x25519plus", EncryptionMode: "native", EncryptionRtt: "1rtt", EncryptionPassword: key},
		{Name: "Split XHTTP", Type: "vless", Security: "tls", Transport: "splithttp", Path: "/up", XhttpMode: "stream-up",
			XhttpExtra: `{"headers":{"X-Test":"yes"},"xPaddingBytes":"100-120","noGRPCHeader":true,"sessionIDKey":"session","sessionIDPlacement":"query","xmux":{"maxConcurrency":"4-8"},"downloadSettings":{"address":"2001:db8::20","port":8443,"network":"xhttp","security":"tls","tlsSettings":{"serverName":"down.example","alpn":["h2"]},"xhttpSettings":{"path":"/down","host":"down.example","extra":{"headers":{"X-Lane":"down"},"xmux":{"hKeepAlivePeriod":20}}}}}`},
		{Name: "same", Type: "vless"}, {Name: "same", Type: "trojan", Security: "tls"},
		{Name: "same (2)", Type: "vless"}, {Name: "DIRECT", Type: "vless"}, {Name: "🚀 Proxy", Type: "vless"},
	}
	for _, typ := range []string{"vmess", "vless", "trojan"} {
		proxies = append(proxies, Proxy{Name: typ + " upgrade", Type: typ, Transport: "httpupgrade", Security: "tls", Path: "/chat # 34", Host: "ws.example"})
	}
	unsupported := []Proxy{
		{Name: "custom", Type: "nowhere"}, {Name: "bad transport", Type: "vmess", Transport: "xhttp"},
		{Name: "bad SSR", Type: "shadowsocksr", SSRProtocol: "auth_chain_f"},
		{Name: "bad extra", Type: "vless", Transport: "xhttp", XhttpExtra: "{"},
		{Name: "bad downlink", Type: "vless", Transport: "xhttp", XhttpExtra: `{"downloadSettings":{"xhttpSettings":{"extra":"invalid"}}}`},
		{Name: "bad split", Type: "vless", Transport: "xhttp", XhttpMode: "stream-one", XhttpExtra: `{"downloadSettings":{"port":8443}}`},
		{Name: "plain Trojan", Type: "trojan", Security: "none"}, {Name: "unsupported Reality", Type: "anytls", Security: "reality"},
	}
	for _, tc := range []struct {
		name    string
		proxies []Proxy
		want    int
	}{
		{"mixed", append(append([]Proxy{}, proxies...), unsupported...), len(proxies)}, {"empty", nil, 0}, {"unsupported", unsupported, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range tc.proxies {
				tc.proxies[i].Server = "[2001:db8::42]"
				tc.proxies[i].Port = 443
			}
			client := Client{ClientTemplate: string(template), OutputFormat: "yaml", Proxies: tc.proxies, UserInfo: User{ID: 42, Password: uuid, ExpiredAt: time.Unix(2000000000, 0)}}
			payload, err := client.Build()
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Proxies []map[string]any
				Groups  []struct {
					Name    string
					Proxies []string
				} `yaml:"proxy-groups"`
			}
			if err := yaml.Unmarshal(payload, &cfg); err != nil {
				t.Fatal(err)
			}
			byName := map[string]map[string]any{}
			for _, p := range cfg.Proxies {
				name := p["name"].(string)
				if byName[name] != nil || p["server"] != "2001:db8::42" {
					t.Fatalf("duplicate name or incorrect IPv6 host: %v", p)
				}
				byName[name] = p
			}
			if len(byName) != tc.want {
				t.Fatalf("got %d proxies, want %d", len(byName), tc.want)
			}
			for _, group := range cfg.Groups {
				if group.Name != "🌏 Auto" {
					continue
				}
				if tc.want == 0 && !reflect.DeepEqual(group.Proxies, []string{"REJECT"}) {
					t.Fatalf("empty auto group: %v", group.Proxies)
				}
				if tc.want > 0 {
					if len(group.Proxies) != len(byName) {
						t.Fatal("incomplete auto group")
					}
					for _, n := range group.Proxies {
						if byName[n] == nil {
							t.Fatalf("missing proxy %s", n)
						}
					}
				}
			}
			if tc.want > 0 {
				for _, typ := range []string{"vmess", "vless", "trojan"} {
					assertClashFields(t, byName[typ+" upgrade"], map[string]any{"network": "ws", "ws-opts": map[string]any{"v2ray-http-upgrade": true, "path": "/chat # 34", "headers": map[string]any{"Host": "ws.example"}}})
				}
				assertClashFields(t, byName["TUIC"], map[string]any{"uuid": uuid, "password": uuid, "heartbeat-interval": 15000, "alpn": []any{"h3"}})
				assertClashFields(t, byName["Mieru"], map[string]any{"transport": "UDP", "username": uuid, "password": uuid, "multiplexing": "MULTIPLEXING_MIDDLE", "traffic-pattern": "GgQIARAK"})
				assertClashFields(t, byName["SSR"], map[string]any{"password": "key: #literal", "protocol-param": "42:" + uuid, "udp": false})
				assertClashFields(t, byName["SS plugin"], map[string]any{"udp-over-tcp": true, "plugin-opts": map[string]any{"fingerprint": pin, "tls": true}})
				assertClashFields(t, byName["SS2022"], map[string]any{"password": base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + ":" + base64.StdEncoding.EncodeToString([]byte(uuid[:16]))})
				assertClashFields(t, byName["Encryption"], map[string]any{"encryption": "mlkem768x25519plus.native.1rtt." + key})
				assertClashFields(t, byName["VMess REALITY"], map[string]any{"reality-opts": map[string]any{"public-key": key, "short-id": "00000001"}})
				assertClashFields(t, byName["Split XHTTP"], map[string]any{"xhttp-opts": map[string]any{"session-key": "session", "session-placement": "query", "no-grpc-header": true, "reuse-settings": map[string]any{"max-concurrency": "4-8"}, "download-settings": map[string]any{"server": "2001:db8::20", "port": 8443, "host": "down.example", "path": "/down", "headers": map[string]any{"X-Lane": "down"}, "reuse-settings": map[string]any{"h-keep-alive-period": 20}}}})
				for _, n := range []string{"same", "same (2)", "same (3)", "DIRECT (2)", "🚀 Proxy (2)"} {
					if byName[n] == nil {
						t.Fatal("missing " + n)
					}
				}
			}
			config := filepath.Join(t.TempDir(), "config.yaml")
			if err = os.WriteFile(config, payload, 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(os.Getenv("MIHOMO_BIN"), "-d", home, "-f", config, "-t").CombinedOutput()
			if err != nil || strings.Contains(string(out), "replace fallback-filter.geosite") {
				t.Fatalf("mihomo -t: %v\n%s", err, out)
			}
		})
	}
}

func assertClashFields(t *testing.T, actual, expected map[string]any) {
	t.Helper()
	for key, want := range expected {
		if sub, ok := want.(map[string]any); ok {
			got, ok := actual[key].(map[string]any)
			if !ok {
				t.Fatalf("expected map at %q, got %#v", key, actual[key])
			}
			assertClashFields(t, got, sub)
		} else if !reflect.DeepEqual(actual[key], want) {
			t.Errorf("%q = %#v, want %#v", key, actual[key], want)
		}
	}
}
