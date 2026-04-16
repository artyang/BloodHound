// Copyright 2025 Specter Ops, Inc.
//
// Licensed under the Apache License, Version 2.0
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
package queries

import (
	"fmt"
	"strings"

	"github.com/specterops/bloodhound/cmd/api/src/model"
	"github.com/specterops/dawgs/cypher/models/cypher"
	"github.com/specterops/dawgs/cypher/models/walk"
	"github.com/specterops/dawgs/graph"
)

const (
	// Below are constant values for all accepted relationship type shortcuts
	allPrefix = "ALL"
	suffix    = "_ATTACK_PATHS"
)

var (
	allAttackPathsRelationshipShortcutType = fmt.Sprintf("%s%s", allPrefix, suffix)
)

// Rewriter rewrites certain Cypher AST elements to add additional functionality post-parsing.
type Rewriter struct {
	walk.Visitor[cypher.SyntaxNode]

	HasMutation                 bool
	HasRelationshipTypeShortcut bool
	attackPathsByExtension      map[string]graph.Kinds
}

func NewRewriter(relationships model.GraphSchemaRelationshipKindsWithNamedSchema) *Rewriter {
	return &Rewriter{
		attackPathsByExtension: buildAttackPathsByExtension(relationships),
		Visitor:                walk.NewVisitor[cypher.SyntaxNode](),
	}
}

// buildAttackPathsByExtension groups traversable relationships by schema extension.
// The returned map is keyed by the extension name uppercased and suffixed with
// _ATTACK_PATHS and the value is the set of traversable relationship kinds
// belonging to that extension.
func buildAttackPathsByExtension(relationships model.GraphSchemaRelationshipKindsWithNamedSchema) map[string]graph.Kinds {
	var (
		attackPathsByExtension = make(map[string]graph.Kinds)
		seenByExtension        = make(map[string]map[string]struct{})
	)

	for _, relationship := range relationships {
		if !relationship.IsTraversable {
			continue
		}

		var extensionKey = strings.ToUpper(relationship.SchemaName) + suffix

		if _, ok := seenByExtension[extensionKey]; !ok {
			seenByExtension[extensionKey] = make(map[string]struct{})
		}

		if _, exists := seenByExtension[extensionKey][relationship.Name]; exists {
			continue
		}

		seenByExtension[extensionKey][relationship.Name] = struct{}{}
		attackPathsByExtension[extensionKey] = append(attackPathsByExtension[extensionKey], graph.StringKind(relationship.Name))
	}

	return attackPathsByExtension
}

func (s *Rewriter) Enter(node cypher.SyntaxNode) {
	switch typedNode := node.(type) {
	case *cypher.UpdatingClause:
		s.HasMutation = true

	case *cypher.RelationshipPattern:
		// The logic below handles relationship type shortcuts where the following type names expand into a collection
		// of kinds sourced from the attackPathsByExtension map built at Rewriter construction time. Literal (non-shortcut)
		// kinds mixed in with shortcuts are preserved and the resulting kind list is deduplicated.
		var combinedKinds graph.Kinds
		for _, kind := range typedNode.Kinds {
			var kindName = kind.String()

			if kindName == allAttackPathsRelationshipShortcutType {
				s.HasRelationshipTypeShortcut = true
				for _, extensionKinds := range s.attackPathsByExtension {
					combinedKinds = append(combinedKinds, extensionKinds...)
				}
			} else if extensionKinds, ok := s.attackPathsByExtension[kindName]; ok {
				s.HasRelationshipTypeShortcut = true
				combinedKinds = append(combinedKinds, extensionKinds...)
			} else {
				combinedKinds = append(combinedKinds, kind)
			}
		}

		if s.HasRelationshipTypeShortcut {
			typedNode.Kinds = deduplicateKinds(combinedKinds)
		}
	}
}

// deduplicateKinds removes duplicate kinds from the list while preserving order.
func deduplicateKinds(kinds graph.Kinds) graph.Kinds {
	var (
		seenKinds         = make(map[graph.Kind]struct{})
		deduplicatedKinds = make(graph.Kinds, 0, len(kinds))
	)

	for _, kind := range kinds {
		if _, ok := seenKinds[kind]; ok {
			continue
		}
		seenKinds[kind] = struct{}{}
		deduplicatedKinds = append(deduplicatedKinds, kind)
	}

	return deduplicatedKinds
}
