package main

import (
  "os"
  "github.com/jarmo/secrets-web/v6/cli"
)

const VERSION = "6.2.0"

var version = "v" + VERSION

func main() {
  cli.Command("secrets-web " + version, os.Args[1:]).Execute()
}

