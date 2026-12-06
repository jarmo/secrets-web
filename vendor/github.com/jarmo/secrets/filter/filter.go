package filter

import (
  "strings"
  "unicode"
)

// List returns matching items in their original order without modifying the input.
// The predicate selects searchable fields and can additionally check exact matches.
func List[T any](items []T, query string, match func(T, func(string) bool) bool) []T {
  lowerQuery := []rune(strings.ToLower(query))
  matches := func(value string) bool { return fuzzyMatch(value, lowerQuery) }
  var results []T
  for _, item := range items {
    if match(item, matches) {
      results = append(results, item)
    }
  }
  return results
}

// fuzzyMatch reports whether all query runes appear in order (not necessarily
// consecutively). The query must already be lowercased.
func fuzzyMatch(value string, query []rune) bool {
  if len(query) == 0 {
    return true
  }
  next := 0
  for _, character := range value {
    if unicode.ToLower(character) == query[next] {
      next++
      if next == len(query) {
        return true
      }
    }
  }
  return false
}
