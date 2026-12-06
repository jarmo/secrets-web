package list

import (
  "strings"
  "sort"
  "github.com/jarmo/secrets/secret"
  "github.com/jarmo/secrets/filter"
)

func Execute(secrets []secret.Secret, query string) []secret.Secret {
  matches := filter.List(secrets, query, func(secret secret.Secret, matches func(string) bool) bool {
    return secret.Id.String() == query || matches(secret.Name) || matches(secret.Value)
  })

  return sortByName(matches)
}

func sortByName(secrets []secret.Secret) []secret.Secret {
  sort.Slice(secrets, func(i, j int) bool { return strings.ToLower(secrets[i].Name) < strings.ToLower(secrets[j].Name) })
  return secrets
}
