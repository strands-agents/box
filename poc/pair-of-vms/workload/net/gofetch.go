// PROTOTYPE (egress broker): a static Go client that ignores the proxy variables. Usage: gofetch URL
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
)

func main() {
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	response, err := client.Get(os.Args[1])
	if err != nil {
		fmt.Println("go: error:", err)
		os.Exit(1)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	issuer := ""
	if response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
		issuer = " issuer=" + response.TLS.PeerCertificates[0].Issuer.CommonName
	}
	fmt.Printf("go: %d %d bytes%s\n", response.StatusCode, len(body), issuer)
}
