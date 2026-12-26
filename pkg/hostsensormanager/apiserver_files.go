package hostsensormanager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	"sigs.k8s.io/yaml"
)

const (
	auditPolicyFileArg          = "--audit-policy-file"
	encryptionProviderConfigArg = "--encryption-provider-config"
)

var encryptionProviders = []string{"aescbc", "aesgcm", "identity", "kms", "secretbox"}

// apiServerFile describes the file that a flag of the API server names, with the content that filter keeps.
// It is nil when the flag is not set or the file cannot be read.
func apiServerFile(ctx context.Context, proc *ProcessDetails, arg string, filter func([]byte) ([]byte, error)) *FileInfo {
	filePath, ok := proc.GetArg(arg)
	if !ok || filePath == "" {
		return nil
	}
	hostFile, filePath, err := processFile(proc, filePath)
	var info *FileInfo
	if err == nil {
		info, err = MakeFileInfo(hostFile, false)
	}
	if err != nil {
		logger.L().Ctx(ctx).Debug("failed to find an API server file",
			helpers.String("flag", arg), helpers.String("path", filePath), helpers.Error(err))
		return nil
	}
	info.Path = filePath
	content, err := readRegularFile(hostFile, maxSensedFileSize)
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

// processFile finds a file as the process does: relative to its working directory, and with
// symlinks that stay in its root. It returns the path for node-agent and the absolute path
// for the process.
func processFile(proc *ProcessDetails, filePath string) (hostFile, absPath string, err error) {
	if !path.IsAbs(filePath) {
		cwd, err := os.Readlink(hostPath(path.Join(procDirName, fmt.Sprint(proc.PID), "cwd")))
		if err != nil {
			return "", filePath, err
		}
		// path.Join would remove "link/.." before the symlink is resolved
		filePath = strings.TrimSuffix(cwd, "/") + "/" + filePath
	}
	hostFile, err = securejoin.SecureJoin(proc.RootDir(), filePath)
	return hostFile, filePath, err
}

// auditPolicyContent returns the fields of an audit policy. Comments, unknown fields, the metadata
// and more documents in the file are left out, because they can hold anything.
func auditPolicyContent(content []byte) ([]byte, error) {
	var policy auditv1.Policy
	// the error of the parser can quote the file
	if err := yaml.Unmarshal(content, &policy); err != nil || policy.Kind != "Policy" || !strings.HasPrefix(policy.APIVersion, "audit.k8s.io/") {
		return nil, errors.New("not an audit policy")
	}
	policy.ObjectMeta = metav1.ObjectMeta{}
	return json.Marshal(policy)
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
				switch {
				case !slices.Contains(encryptionProviders, name):
					delete(provider, name)
				case name != "kms" || settings == nil:
					provider[name] = &kmsProvider{}
				}
			}
		}
	}
	return json.Marshal(config)
}
