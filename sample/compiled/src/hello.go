//go:build ignore
// hello.go -- Go sample source. No Go toolchain on this machine, so the Go sample
// in by-language is an "ELF with Go buildinfo / gopclntab markers", which covers the Go language detection branch.
package main

import (
    "fmt"
    "os"
)

func fold(v []int) int {
    s := 0
    for _, x := range v { s += x * 3 }
    return s
}

func main() {
    v := []int{3, 1, 4, 1, 5}
    fmt.Println("rvsite-go-sample", "args=", len(os.Args), "fold=", fold(v))
}
