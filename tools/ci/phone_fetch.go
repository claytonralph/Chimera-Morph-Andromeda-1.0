// SPDX-License-Identifier: Apache-2.0

//go:build ignore

// Command phone_fetch opens web addresses from inside the emulated phone of
// e2e_android.py. Android has no tool for it on all versions.
//
//	phone_fetch SECONDS URL   the answer, and on a second line size and Mbit/s
//	phone_fetch noise URL     tries again and again, forever
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"time"
)

func fetch(url string, limit time.Duration) ([]byte, time.Duration, error) {
	client := http.Client{Timeout: limit, Transport: &http.Transport{DisableKeepAlives: true}}
	begin := time.Now()
	r, err := client.Get(url)
	if err != nil {
		return nil, 0, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	return body, time.Since(begin), err
}

func main() {
	if os.Args[1] == "noise" {
		for {
			_, _, _ = fetch(os.Args[2], time.Second)
			time.Sleep(50 * time.Millisecond)
		}
	}
	seconds, _ := strconv.ParseFloat(os.Args[1], 64)
	body, took, err := fetch(os.Args[2], time.Duration(seconds*float64(time.Second)))
	if err != nil {
		fmt.Println("failed:", err)
		os.Exit(1)
	}
	if len(body) < 200 {
		fmt.Println(string(body))
	} else {
		fmt.Println("-")
	}
	fmt.Printf("%d %.0f\n", len(body), float64(len(body))*8/1e6/took.Seconds())
}
