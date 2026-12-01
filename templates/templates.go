package templates

import (
  "embed"
  "html/template"
  "path"
)

//go:embed views/*.tmpl
var files embed.FS

func Create() (*template.Template, error) {
  tmpl := template.New("")
  entries, err := files.ReadDir("views")
  if err != nil {
    return nil, err
  }
  for _, entry := range entries {
    name := entry.Name()
    content, err := files.ReadFile(path.Join("views", name))
    if err != nil {
      return nil, err
    }
    if _, err := tmpl.New("/templates/views/" + name).Parse(string(content)); err != nil {
      return nil, err
    }
  }
  return tmpl, nil
}

func Path(name string) string {
  return "/templates/views/" + name + ".tmpl"
}
