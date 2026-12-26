package hostsensormanager

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	testAuditPolicy = "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n- level: Metadata\n"
	// the values of the keys are not base64, they only have to be recognised in the output
	testEncryptionConfig = `apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: ["secrets", "configmaps"]
  providers:
  - aescbc:
      keys:
      - name: key1
        secret: DO-NOT-COPY
  - kms:
      apiVersion: v2
      name: aws-encryption-provider
      endpoint: unix:///DO-NOT-COPY.sock
  - identity: {}
`
)

func senseAPIServer(t *testing.T, args []string, files map[string]string) *ApiServerInfo {
	t.Helper()
	prefix := t.TempDir()
	t.Cleanup(SetHostFSPrefixForTest(prefix))
	proc := filepath.Join(prefix, "proc", "123")
	require.NoError(t, os.MkdirAll(proc, 0o755))
	cmdline := strings.Join(append([]string{"kube-apiserver"}, args...), "\x00") + "\x00"
	require.NoError(t, os.WriteFile(filepath.Join(proc, "cmdline"), []byte(cmdline), 0o644))
	for name, content := range files {
		file := filepath.Join(proc, "root", name)
		require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o755))
		if target, ok := strings.CutPrefix(content, "symlink to "); ok {
			require.NoError(t, os.Symlink(target, file))
			continue
		}
		require.NoError(t, os.WriteFile(file, []byte(content), 0o600))
	}
	require.NoError(t, os.Symlink("/work", filepath.Join(proc, "cwd")))
	data, err := NewControlPlaneInfoSensor("master-0").Sense()
	require.NoError(t, err)
	info := data.(*ControlPlaneInfoSpec).APIServerInfo
	require.NotNil(t, info)
	return info
}

// auditPolicy returns the collected policy without the empty metadata of the type.
func auditPolicy(t *testing.T, info *ApiServerInfo) string {
	t.Helper()
	require.NotNil(t, info.AuditPolicyFile)
	var policy map[string]any
	require.NoError(t, json.Unmarshal(info.AuditPolicyFile.Content, &policy))
	require.Empty(t, policy["metadata"])
	delete(policy, "metadata")
	content, err := json.Marshal(policy)
	require.NoError(t, err)
	return string(content)
}

func TestAPIServerFilesAreCollected(t *testing.T) {
	info := senseAPIServer(t,
		[]string{"--audit-policy-file=/etc/kubernetes/audit.yaml", "--encryption-provider-config", "/etc/kubernetes/enc.yaml"},
		map[string]string{"/etc/kubernetes/audit.yaml": testAuditPolicy, "/etc/kubernetes/enc.yaml": testEncryptionConfig})

	require.NotNil(t, info.AuditPolicyFile)
	require.Equal(t, "/etc/kubernetes/audit.yaml", info.AuditPolicyFile.Path)
	require.Equal(t, 0o600, info.AuditPolicyFile.Permissions)
	require.YAMLEq(t, testAuditPolicy, auditPolicy(t, info))

	require.NotNil(t, info.EncryptionProviderConfigFile)
	require.Equal(t, "/etc/kubernetes/enc.yaml", info.EncryptionProviderConfigFile.Path)
	require.JSONEq(t, `{
		"apiVersion": "apiserver.config.k8s.io/v1",
		"kind": "EncryptionConfiguration",
		"resources": [{
			"resources": ["secrets", "configmaps"],
			"providers": [{"aescbc": {}}, {"kms": {"apiVersion": "v2", "name": "aws-encryption-provider"}}, {"identity": {}}]
		}]
	}`, string(info.EncryptionProviderConfigFile.Content))
	require.NotContains(t, string(info.EncryptionProviderConfigFile.Content), "DO-NOT-COPY")
}

func TestAPIServerFilesAreFoundAsTheAPIServerDoes(t *testing.T) {
	other := strings.Replace(testAuditPolicy, "Metadata", "None", 1)
	for _, tt := range []struct {
		name  string
		args  []string
		path  string
		files map[string]string
	}{
		{"relative to the working directory", []string{"--audit-policy-file=audit.yaml"}, "/work/audit.yaml",
			map[string]string{"/work/audit.yaml": testAuditPolicy, "/audit.yaml": other}},
		{"absolute symlink", []string{"--audit-policy-file=/etc/audit.yaml"}, "/etc/audit.yaml",
			map[string]string{"/etc/audit.yaml": "symlink to /run/node-agent-test/audit.yaml", "/run/node-agent-test/audit.yaml": testAuditPolicy}},
		{"parent of a symlink", []string{"--audit-policy-file=link/../audit.yaml"}, "/work/link/../audit.yaml",
			map[string]string{"/opt/a/b/f": "", "/work/link": "symlink to /opt/a/b", "/opt/a/audit.yaml": testAuditPolicy, "/work/audit.yaml": other}},
		{"repeated flag", []string{"--audit-policy-file=/old.yaml", "--audit-policy-file", "/new.yaml"}, "/new.yaml",
			map[string]string{"/old.yaml": other, "/new.yaml": testAuditPolicy}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			info := senseAPIServer(t, tt.args, tt.files)
			require.NotNil(t, info.AuditPolicyFile)
			require.Equal(t, tt.path, info.AuditPolicyFile.Path)
			require.YAMLEq(t, testAuditPolicy, auditPolicy(t, info))
		})
	}
}

func TestAPIServerFilesWithoutTheFlags(t *testing.T) {
	info := senseAPIServer(t, []string{"--allow-privileged=true"}, nil)
	require.Nil(t, info.AuditPolicyFile)
	require.Nil(t, info.EncryptionProviderConfigFile)
}

// Only an audit policy and an encryption configuration are copied. Other files are described.
func TestAPIServerFilesOfAnotherKindAreNotCopied(t *testing.T) {
	for name, content := range map[string]string{
		"text":        "root:x:0:0:root:/root:/bin/bash\n",
		"kubeconfig":  "apiVersion: v1\nkind: Config\nusers: []\n",
		"wrong types": "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources: DO-NOT-COPY\n",
		"empty":       "",
	} {
		t.Run(name, func(t *testing.T) {
			info := senseAPIServer(t, []string{"--audit-policy-file=/f", "--encryption-provider-config=/f"}, map[string]string{"/f": content})
			require.NotNil(t, info.AuditPolicyFile)
			require.Empty(t, info.AuditPolicyFile.Content)
			require.NotNil(t, info.EncryptionProviderConfigFile)
			require.Empty(t, info.EncryptionProviderConfigFile.Content)
		})
	}
}

// Every field that the API server reads is kept, nothing else is.
func TestAuditPolicyHasOnlyTheFieldsOfAPolicy(t *testing.T) {
	const fields = `apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: ["RequestReceived"]
omitManagedFields: true
rules:
- level: Metadata
  users: ["system:kube-proxy"]
  userGroups: ["system:nodes"]
  verbs: ["get"]
  resources:
  - group: ""
    resources: ["secrets"]
    resourceNames: ["a"]
  namespaces: ["kube-system"]
  omitStages: ["ResponseStarted"]
  omitManagedFields: false
- level: None
  nonResourceURLs: ["/healthz*"]
`
	const expected = `{"apiVersion":"audit.k8s.io/v1","kind":"Policy","omitStages":["RequestReceived"],"omitManagedFields":true,"rules":[
		{"level":"Metadata","users":["system:kube-proxy"],"userGroups":["system:nodes"],"verbs":["get"],
		 "resources":[{"resources":["secrets"],"resourceNames":["a"]}],"namespaces":["kube-system"],
		 "omitStages":["ResponseStarted"],"omitManagedFields":false},
		{"level":"None","nonResourceURLs":["/healthz*"]}]}`
	for name, content := range map[string]string{
		"only the fields":     fields,
		"comments":            "# DO-NOT-COPY\n" + strings.Replace(fields, "- level: None", "# DO-NOT-COPY\n- level: None # DO-NOT-COPY", 1),
		"unknown field":       fields + "note: DO-NOT-COPY\n",
		"unknown rule field":  strings.Replace(fields, "- level: None", "- level: None\n  note: DO-NOT-COPY", 1),
		"metadata":            fields + "metadata:\n  name: DO-NOT-COPY\n  annotations: {note: DO-NOT-COPY}\n",
		"another object":      fields + "---\napiVersion: v1\nkind: Secret\nstringData:\n  note: DO-NOT-COPY\n",
		"empty last document": fields + "---\n",
		"repeated key":        fields + "omitManagedFields: true\n",
	} {
		t.Run(name, func(t *testing.T) {
			info := senseAPIServer(t, []string{"--audit-policy-file=/audit.yaml"}, map[string]string{"/audit.yaml": content})
			require.JSONEq(t, expected, auditPolicy(t, info))
			// the report has the content in base64, so look at the bytes
			require.NotContains(t, string(info.AuditPolicyFile.Content), "DO-NOT-COPY")
		})
	}
}

func TestEncryptionConfigurationWithAnUnknownProvider(t *testing.T) {
	content := strings.Replace(testEncryptionConfig, "  - identity: {}", "  - DO-NOT-COPY: {}\n  - identity: {}", 1)
	info := senseAPIServer(t, []string{"--encryption-provider-config=/enc.yaml"}, map[string]string{"/enc.yaml": content})
	require.NotNil(t, info.EncryptionProviderConfigFile)
	require.NotContains(t, string(info.EncryptionProviderConfigFile.Content), "DO-NOT-COPY")
	require.Contains(t, string(info.EncryptionProviderConfigFile.Content), `{},{"identity":{}}`)
}
