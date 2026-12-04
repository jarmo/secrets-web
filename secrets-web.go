package main

import (
  "os"
  "github.com/jarmo/secrets-web/v5/cli"
)

const VERSION = "5.0.0"

var version = "v" + VERSION

func main() {
  cli.Command("secrets-web " + version, os.Args[1:]).Execute()
}

