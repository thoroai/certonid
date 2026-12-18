package sshca

import (
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
)

func TestRequestPolicyIsOffByDefault(t *testing.T) {
	resetConfig(t)
	for _, certType := range []string{"user", "host", ""} {
		assert.NoError(t, validateRequestPolicy(&CertificateRequest{CertType: certType}))
	}
}

func TestAllowedTypes(t *testing.T) {
	for _, tc := range []struct {
		allowed  []string
		certType string
		want     string
	}{
		{[]string{"user"}, "user", ""},
		{[]string{"user"}, "", ""}, // the signer issues a user certificate
		{[]string{"user"}, "host", `"host" is not allowed`},
		{[]string{"host"}, "user", `"user" is not allowed`},
		{[]string{"host"}, "other", `"user" is not allowed`},
		{[]string{"user", "host"}, "host", ""},
	} {
		resetConfig(t)
		viper.Set("certificates.allowed_types", tc.allowed)
		err := validateRequestPolicy(&CertificateRequest{CertType: tc.certType})
		if tc.want == "" {
			assert.NoError(t, err)
		} else {
			assert.ErrorContains(t, err, tc.want)
		}
	}
}

func TestKMSAuthRequiredFailsBeforeCAAccess(t *testing.T) {
	for _, tc := range []struct {
		name, certType, username, token, omit, want string
	}{
		{name: "host", certType: "host", username: "alice", token: "bad", want: "only user certificates"},
		{name: "missing token", certType: "user", username: "alice", want: "KMSAuth token"},
		{name: "invalid token", certType: "user", username: "alice", token: "!", want: "kmsauth token"},
		{name: "missing key", certType: "user", username: "alice", omit: "kmsauth.key_id", want: "needs kmsauth.key_id"},
		{name: "missing service", certType: "user", username: "alice", omit: "kmsauth.service_id", want: "needs kmsauth.service_id"},
		{name: "missing region", certType: "user", username: "alice", omit: "kmsauth.region", want: "needs kmsauth.region"},
		{name: "empty username", certType: "user", want: "username"},
		{name: "padded username", certType: "user", username: " alice ", want: "username"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetConfig(t)
			t.Setenv("AWS_ACCESS_KEY_ID", "test")
			t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
			// The CA file does not exist: reaching it would change the error.
			viper.Set("ca.path", filepath.Join(t.TempDir(), "missing-ca"))
			viper.Set("kmsauth.required", true)
			viper.Set("kmsauth.key_id", "test-auth-key")
			viper.Set("kmsauth.service_id", "ssh")
			viper.Set("kmsauth.region", "us-east-2")
			viper.Set("kmsauth.max_valid_until", "1h")
			if tc.omit != "" {
				viper.Set(tc.omit, "")
			}
			_, err := GenerateCertificate(&CertificateRequest{
				CertType:     tc.certType,
				Username:     tc.username,
				KMSAuthToken: tc.token,
				ValidUntil:   "1h",
			})
			assert.ErrorContains(t, err, tc.want)
		})
	}
}
