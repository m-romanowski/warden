package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"sort"
	"strings"
	"time"
)

func get(label string, roots *x509.CertPool) {
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{RootCAs: roots}},
	}
	response, err := client.Get("https://" + os.Getenv("PROBE_HOST") + ":" + os.Getenv("PROBE_PORT") + "/probe")
	if err != nil {
		fmt.Printf("%s=error %v\n", label, err)
		return
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	fmt.Printf("%s=%d %s\n", label, response.StatusCode, body)
}

func main() {
	pem, err := os.ReadFile("ca.pem")
	if err != nil {
		fmt.Printf("ca=error %v\n", err)
		return
	}
	pinned := x509.NewCertPool()
	pinned.AppendCertsFromPEM(pem)
	get("https-pinned", pinned)
	get("https-system", nil)
	addresses, err := net.LookupHost("localhost")
	sort.Strings(addresses)
	fmt.Printf("lookup-localhost=%s err=%v\n", strings.Join(addresses, ","), err)
	current, err := user.Current()
	if err != nil {
		fmt.Printf("user=error %v\n", err)
	} else {
		groups, groupErr := current.GroupIds()
		fmt.Printf("user=%s groups=%d err=%v\n", current.Username, len(groups), groupErr)
	}
	zone, _ := time.Now().Zone()
	fmt.Printf("tz=%s\n", zone)
}
