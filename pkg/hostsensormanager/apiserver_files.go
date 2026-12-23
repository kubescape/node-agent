package hostsensormanager

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"strings"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const (
	auditPolicyFileArg          = "--audit-policy-file"
	encryptionProviderConfigArg = "--encryption-provider-config"
)

// apiServerFile describes the file that a flag of the API server names, with the content that filter keeps.
// It is nil when the flag is not set or the file cannot be read.
func apiServerFile(ctx context.Context, proc *ProcessDetails, arg string, filter func([]byte) ([]byte, error)) *FileInfo {
	filePath, ok := proc.GetArg(arg)
	if !ok || filePath == "" {
		return nil
	}
	info := makeContaineredFileInfoVerbose(ctx, proc, filePath, false, helpers.String("flag", arg))
	if info == nil {
		return nil
	}
	content, err := readRegularFile(path.Join(proc.RootDir(), filePath), maxSensedFileSize)
	if err == nil {
		content, err = filter(content)
	}
	if err != nil {
		logger.L().Ctx(ctx).Warning("failed to read the content of an API server file",
			helpers.String("flag", arg), helpers.String("path", filePath), helpers.Error(err))
		return info
	}
	info.Content = content
	return info
}

// auditPolicyContent returns the content if it is an audit policy. Other content is left out.
func auditPolicyContent(content []byte) ([]byte, error) {
	var policy metav1.TypeMeta
	if err := yaml.Unmarshal(content, &policy); err != nil || policy.Kind != "Policy" || !strings.HasPrefix(policy.APIVersion, "audit.k8s.io/") {
		return nil, errors.New("not an audit policy")
	}
	return content, nil
}

// encryptionConfigContent returns the resources and the names of their providers of an encryption configuration.
// Everything else is left out, because the file holds the encryption keys.
func encryptionConfigContent(content []byte) ([]byte, error) {
	type kmsProvider struct {
		APIVersion string `json:"apiVersion,omitempty"`
		Name       string `json:"name,omitempty"`
	}
	type resource struct {
		Resources []string                  `json:"resources"`
		Providers []map[string]*kmsProvider `json:"providers"`
	}
	var config struct {
		metav1.TypeMeta `json:",inline"`
		Resources       []resource `json:"resources"`
	}
	// the error of the parser can quote the file
	if err := yaml.Unmarshal(content, &config); err != nil || config.Kind != "EncryptionConfiguration" || !strings.HasPrefix(config.APIVersion, "apiserver.config.k8s.io/") {
		return nil, errors.New("not an encryption configuration")
	}
	for _, resource := range config.Resources {
		for _, provider := range resource.Providers {
			for name, settings := range provider {
				if name != "kms" || settings == nil {
					provider[name] = &kmsProvider{}
				}
			}
		}
	}
	return json.Marshal(config)
}
