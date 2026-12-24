package hostsensormanager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	securejoin "github.com/cyphar/filepath-securejoin"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	yamlv3 "gopkg.in/yaml.v3"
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

// auditPolicyContent returns the content if it is an audit policy. Other content is left out.
func auditPolicyContent(content []byte) ([]byte, error) {
	var policy metav1.TypeMeta
	if err := yaml.Unmarshal(content, &policy); err != nil || policy.Kind != "Policy" || !strings.HasPrefix(policy.APIVersion, "audit.k8s.io/") {
		return nil, errors.New("not an audit policy")
	}
	// only the first document was checked, more documents must be empty
	documents := yamlv3.NewDecoder(bytes.NewReader(content))
	for i := 0; ; i++ {
		// a node, because the API server accepts a policy with a repeated key
		var document yamlv3.Node
		err := documents.Decode(&document)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || (i > 0 && document.Content[0].ShortTag() != "!!null") {
			return nil, errors.New("more than an audit policy in the file")
		}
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
