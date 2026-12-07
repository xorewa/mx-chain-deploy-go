package main

import (
	"fmt"
	"os"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/zip"
)

func main() {
	if len(os.Args) != 6 {
		panic("module path, version, local repository, commit, output zip required")
	}
	f, err := os.OpenFile(os.Args[5], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		panic(err)
	}
	if err = zip.CreateFromVCS(f, module.Version{Path: os.Args[1], Version: os.Args[2]}, os.Args[3], os.Args[4], ""); err != nil {
		f.Close()
		panic(err)
	}
	if err = f.Close(); err != nil {
		panic(err)
	}
	sum, err := dirhash.HashZip(os.Args[5], dirhash.Hash1)
	if err != nil {
		panic(err)
	}
	fmt.Println(sum)
}
