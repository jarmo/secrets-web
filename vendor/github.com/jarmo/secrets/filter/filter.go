package filter

import (
  "strings"
  "unicode"
)

// List returns matching items in their original order without modifying the input.
// The predicate selects searchable fields and can additionally check exact matches.
func List[T any](items []T, query string, match func(T, func(string) bool) bool) []T {
  lowerQuery := []rune(strings.ToLower(query))
  prefix := literalPrefix(lowerQuery)
  matches := func(value string) bool { return fuzzyMatch(value, lowerQuery, prefix) }
  var results []T
  for _, item := range items {
    if match(item, matches) {
      results = append(results, item)
    }
  }
  return results
}

// literalPrefix prepares a substring search once per query, so literal matching
// remains linear even for long, repetitive values without copying their contents.
func literalPrefix(query []rune) []int {
  prefix := make([]int, len(query))
  for i, next := 1, 0; i < len(query); i++ {
    for next > 0 && query[i] != query[next] {
      next = prefix[next-1]
    }
    if query[i] == query[next] {
      next++
    }
    prefix[i] = next
  }
  return prefix
}

func literalMatch(value string, query []rune, prefix []int) bool {
  next := 0
  for _, character := range value {
    character = unicode.ToLower(character)
    for next > 0 && character != query[next] {
      next = prefix[next-1]
    }
    if character == query[next] {
      next++
      if next == len(query) {
        return true
      }
    }
  }
  return false
}

// fuzzyMatch preserves literal matches and only permits compact abbreviations
// within individual lines. Long queries are literal to bound the fuzzy search cost.
func fuzzyMatch(value string, query []rune, prefix []int) bool {
  if len(query) == 0 {
    return true
  }
  if literalMatch(value, query, prefix) {
    return true
  }
  if len(query) == 1 || len(query) > 64 {
    return false
  }
  maxSkipped := min(len(query)+2, 8)
  if len(query) == 2 {
    maxSkipped = 2
  }
  // Try every possible start: the earliest occurrence may be too far from
  // the remaining characters while a later occurrence forms a compact match.
  for start, character := range value {
    if unicode.ToLower(character) != query[0] {
      continue
    }
    next, skipped := 0, 0
    for _, character := range value[start:] {
      if character == '\r' || character == '\n' {
        break
      }
      if unicode.ToLower(character) == query[next] {
        next++
        if next == len(query) {
          return true
        }
      } else {
        skipped++
        if skipped > maxSkipped {
          break
        }
      }
    }
  }
  return false
}
