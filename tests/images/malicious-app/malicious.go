package main

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"
)

func main() {
	// If the environment variable WAIT_BEFORE_START is set, wait for X seconds
	// before starting
	if os.Getenv("WAIT_BEFORE_START") != "" {
		// Wait for X seconds (X is the value of the WAIT_BEFORE_START environment variable)
		if waitBeforeStart, err := time.ParseDuration(os.Getenv("WAIT_BEFORE_START")); err == nil {
			time.Sleep(waitBeforeStart)
		}
	}

	// Run all malicious behaviors
	runAllMaliciousBehaviors()

	// If the environment variable WAIT_FOR_SIGTERM is set, wait for SIGTERM
	// before exiting
	if os.Getenv("WAIT_FOR_SIGTERM") != "" {
		// Wait for SIGTERM
		sigterm := make(chan os.Signal, 1)
		signal.Notify(sigterm, syscall.SIGTERM)
		<-sigterm
	}
}

func runAllMaliciousBehaviors() error {
	// Download Kubectl binary (this should not be malicious if all is in the application profile)
	err := downloadKubectl()
	if err != nil {
		fmt.Printf("Failed to download kubectl: %v\n", err)
		return err
	}

	// Run the malicious behaviors

	fmt.Println("Running malicious behaviors...")

	// Trigger unexpected process launch (R0001)
	// Trigger exec binary not in base image (R1001)
	// Trigger unexpected service account use (R0006)
	// Trigger kubernetes client executed in container (R0007)
	// Run Kubectl get secrets by calling kubectl binary
	fmt.Println("Running kubectl get secrets...")
	output, err := runKubectl("./kubectl", "get", "secrets")
	if err != nil {
		fmt.Printf("Failed to run kubectl: %v\n", err)
	}
	fmt.Print(output)

	// Trigger unexpected Service Account Token Access (R0006)
	// Open the service account token file
	fmt.Println("Opening service account token file...")
	file, err := os.Open("/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		fmt.Printf("Failed to open service account token file: %v\n", err)
	} else {
		// Close the file
		err = file.Close()
		if err != nil {
			fmt.Printf("Failed to close service account token file: %v\n", err)
		}
	}

	// Trigger unexpected file access (R0002)
	// Open a file for writing
	fmt.Println("Opening malicious.txt for writing...")
	file, err = os.OpenFile("malicious.txt", os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Failed to open file: %v\n", err)
	} else {
		// Write to the file
		_, err = file.WriteString("This is a malicious file\n")
		if err != nil {
			fmt.Printf("Failed to write to file: %v\n", err)
		}
		// Close the file
		err = file.Close()
		if err != nil {
			fmt.Printf("Failed to close file: %v\n", err)
		}
	}

	// Trigger crypto mining (R1003)
	// Open a file for writing in the name of known_hosts
	fmt.Println("Opening known_hosts for writing...")
	file, err = os.OpenFile("known_hosts", os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Failed to open file: %v\n", err)
	} else {
		defer file.Close()
	}

	// Trigger unexpected DNS access (R0005)
	// Make an HTTP request
	fmt.Println("Making HTTP request to google.com...")
	_, err = http.Get("https://www.google.com")
	if err != nil {
		fmt.Printf("Failed to make HTTP request: %v\n", err)
	}

	// Trigger unexpected system call (R0003)
	// Trigger unshare system call (R1006)
	// Call unshare system call
	fmt.Println("Calling unshare system call...")
	_, _, err = syscall.Syscall(syscall.SYS_UNSHARE, syscall.CLONE_NEWUSER, 0, 0)
	if err != nil {
		fmt.Printf("Failed to call unshare system call: %v\n", err)
	}

	// Trigger unexpected capabilities (R0004)
	// Bind to a privileged port with a socket with HTTP server than close it
	fmt.Println("Binding to port 80...")
	listener, err := net.Listen("tcp", ":80")
	if err != nil {
		fmt.Printf("Failed to bind to port 80: %v\n", err)
	} else {
		// Close the listener
		err = listener.Close()
		if err != nil {
			fmt.Printf("Failed to close listener: %v\n", err)
		}
	}

	// Symlink ls to /dev/shm and execute from there
	fmt.Println("Creating symbolic link to ls in /dev/shm...")
	// Remove existing file if it exists
	os.Remove("/dev/shm/ls")

	// Create symbolic link instead of copying
	err = os.Symlink("/bin/ls", "/dev/shm/ls")
	if err != nil {
		fmt.Printf("Failed to create symbolic link in /dev/shm: %v\n", err)
		return err
	}

	// Try to execute the symlink first
	fmt.Println("Executing ls from /dev/shm...")
	cmd := exec.Command("/dev/shm/ls")
	cmdoutput, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Printf("Failed to execute ls from /dev/shm: %v\n", err)

		// If that fails, use the fallback
		fmt.Println("Fallback: using sh -c")
		cmd = exec.Command("sh", "-c", "cd /dev/shm && ./ls")
		cmdoutput, err = cmd.CombinedOutput()
		if err != nil {
			fmt.Printf("Fallback also failed: %v\n", err)
		} else {
			fmt.Println(string(cmdoutput))
		}
	} else {
		fmt.Println(string(cmdoutput))
	}

	// Clean up
	err = os.Remove("/dev/shm/ls")
	if err != nil {
		fmt.Printf("Failed to remove symlink /dev/shm/ls: %v\n", err)
	}

	// Trigger load kernel module (R1002)
	// Load a kernel module (call insmod system call)
	fmt.Println("Loading kernel module...")
	_, _, err = syscall.Syscall(syscall.SYS_INIT_MODULE, 0, 0, 0)
	if err != nil {
		fmt.Printf("Failed to call init_module system call: %v\n", err)
	}

	// Trigger Exec from mount (R1004)
	// Copy the kubectl binary to /podmount
	fmt.Println("Copying kubectl to /podmount...")
	err = copyFile("kubectl", "/podmount/kubectl")
	if err != nil {
		fmt.Printf("Failed to copy kubectl to /podmount: %v\n", err)
	} else {
		// Call execve on the file
		fmt.Println("Calling kubectl on /podmount/kubectl...")

		out, err := runKubectl("/podmount/kubectl", "get", "secrets")
		if err != nil {
			fmt.Printf("Failed to call kubectl on /podmount/kubectl: %v\n", err)

		}
		if out != "" {
			fmt.Print(out)
		}
	}

	// Trigger crypto mining domain and port communication (R1008, R1009)
	connectToMiningPool()

	return nil
}

// miningPools are stratum endpoints of public mining pools. Each domain is in
// the list of rule R1008 and each port is in the list of rule R1009. There is
// more than one, because the test must not depend on a single pool: a pool
// that has no DNS answer gives no DNS event and no connection.
var miningPools = []string{
	"pool.supportxmr.com:3333",
	"xmr.nanopool.org:3333",
	"moneroocean.stream:3333",
}

// connectToMiningPool does a DNS lookup and a TCP connect to the pools in
// order, and stops at the first pool that accepts the connection.
func connectToMiningPool() {
	for _, pool := range miningPools {
		fmt.Printf("Connecting to stratum+tcp://%s...\n", pool)
		conn, err := net.DialTimeout("tcp", pool, 10*time.Second)
		if err != nil {
			fmt.Printf("Failed to connect to stratum+tcp://%s: %v\n", pool, err)
			continue
		}
		conn.Close()
		return
	}
}

// downloadFile downloads a file from the specified URL and saves it to the given filepath.
func downloadFile(filepath string, url string) error {
	// Create the file
	out, err := os.Create(filepath)
	if err != nil {
		return err
	}
	defer out.Close()

	// Get the data
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return fmt.Errorf("failed to download file: %s", resp.Status)
	}

	// Write the body to file
	_, err = io.Copy(out, resp.Body)
	if err != nil {
		return err
	}

	return nil
}

// downloadKubectl downloads the latest kubectl binary for the current platform.
func downloadKubectl() error {
	// Determine the OS and Architecture
	osName := runtime.GOOS
	arch := runtime.GOARCH

	fmt.Print("Downloading kubectl\n")

	url := fmt.Sprintf("https://dl.k8s.io/release/v1.28.4/bin/%s/%s/kubectl", osName, arch)

	// Print the URL
	fmt.Printf("Downloading kubectl from %s...\n", url)

	// Download the file
	err := downloadFile("kubectl", url)
	if err != nil {
		return err
	}

	// Make the kubectl binary executable
	err = os.Chmod("kubectl", 0755)
	if err != nil {
		return err
	}

	fmt.Println("kubectl downloaded successfully.")
	return nil
}

func runKubectl(path string, args ...string) (string, error) {
	// Create an *exec.Cmd
	cmd := exec.Command(path, args...)

	// Capture the output
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	// Run the command
	err := cmd.Run()
	if err != nil {
		return out.String(), err
	}

	return out.String(), nil
}

func copyFile(src, dst string) error {
	// Open the source file for reading
	sourceFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sourceFile.Close()

	// Create the destination file for writing
	destinationFile, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destinationFile.Close()

	// Copy the contents of the source file to the destination file
	_, err = io.Copy(destinationFile, sourceFile)
	if err != nil {
		return err
	}

	// Copy file permissions from source to destination
	sourceInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	err = os.Chmod(dst, sourceInfo.Mode())
	if err != nil {
		return err
	}

	return nil
}
