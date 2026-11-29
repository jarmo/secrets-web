package main

import (
  "os"
  "github.com/jarmo/secrets-web/v3/cli"
)

const VERSION = "3.0.0"

var version = "v" + VERSION

func main() {
  cli.Command("secrets-web " + version, os.Args[1:]).Execute()
}

