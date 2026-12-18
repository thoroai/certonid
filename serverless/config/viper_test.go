package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKMSDeploymentEnvironment(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "certonid.yml")
	require.NoError(t, os.WriteFile(path, []byte(`ca:
  storage: aws_kms
`), 0600))
	t.Setenv("CERTONID_CONFIG", path)
	t.Setenv("CERTONID_CA_KMS_KEY_ID", "arn:aws:kms:us-east-2:123456789012:key/ca")
	t.Setenv("CERTONID_CA_KMS_REGION", "us-east-2")
	t.Setenv("CERTONID_KMSAUTH_KEY_ID", "arn:aws:kms:us-east-2:123456789012:key/auth")
	t.Setenv("CERTONID_CERTIFICATES_USER_MAX_VALID_UNTIL", "1h")
	t.Setenv("CERTONID_CERTIFICATES_USER_ADDITIONAL_PRINCIPALS", "alice bob")
	InitConfig()
	assert.Equal(t, "aws_kms", viper.GetString("ca.storage"))
	assert.Equal(t, "arn:aws:kms:us-east-2:123456789012:key/ca", viper.GetString("ca.kms.key_id"))
	assert.Equal(t, "us-east-2", viper.GetString("ca.kms.region"))
	assert.True(t, viper.IsSet("kmsauth.key_id"))
	assert.Equal(t, "1h", viper.GetString("certificates.user.max_valid_until"))
	assert.Equal(t, []string{"alice", "bob"}, viper.GetStringSlice("certificates.user.additional_principals"))
}
