// Copyright 2026 Specter Ops, Inc.
//
// Licensed under the Apache License, Version 2.0
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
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
	"testing"

	"github.com/specterops/bloodhound/cmd/api/src/model"
	"github.com/specterops/dawgs/cypher/models/cypher"
	"github.com/specterops/dawgs/graph"
	"github.com/stretchr/testify/require"
)

func testRelationships() model.GraphSchemaRelationshipKindsWithNamedSchema {
	return model.GraphSchemaRelationshipKindsWithNamedSchema{
		{Name: "AZMemberOf", SchemaName: "Azure", IsTraversable: true},
		{Name: "AZContains", SchemaName: "Azure", IsTraversable: true},
		{Name: "AZAddMembers", SchemaName: "Azure", IsTraversable: false},
		{Name: "MemberOf", SchemaName: "AD", IsTraversable: true},
		{Name: "Contains", SchemaName: "AD", IsTraversable: true},
		{Name: "DCSync", SchemaName: "AD", IsTraversable: false},
	}
}

func Test_buildAttackPathsByExtension(t *testing.T) {
	t.Run("groups by uppercased schema name suffixed with _ATTACK_PATHS", func(t *testing.T) {
		attackPathsByExtension := buildAttackPathsByExtension(testRelationships())
		require.Contains(t, attackPathsByExtension, "AZURE_ATTACK_PATHS")
		require.Contains(t, attackPathsByExtension, "AD_ATTACK_PATHS")
	})

	t.Run("filters out non-traversable relationships", func(t *testing.T) {
		attackPathsByExtension := buildAttackPathsByExtension(testRelationships())
		require.ElementsMatch(t, graph.Kinds{graph.StringKind("AZMemberOf"), graph.StringKind("AZContains")}, attackPathsByExtension["AZURE_ATTACK_PATHS"])
		require.ElementsMatch(t, graph.Kinds{graph.StringKind("MemberOf"), graph.StringKind("Contains")}, attackPathsByExtension["AD_ATTACK_PATHS"])
	})

	t.Run("deduplicates duplicate names within an extension", func(t *testing.T) {
		relationships := model.GraphSchemaRelationshipKindsWithNamedSchema{
			{Name: "MemberOf", SchemaName: "AD", IsTraversable: true},
			{Name: "MemberOf", SchemaName: "AD", IsTraversable: true},
		}
		attackPathsByExtension := buildAttackPathsByExtension(relationships)
		require.Len(t, attackPathsByExtension["AD_ATTACK_PATHS"], 1)
	})

	t.Run("nil input returns empty map", func(t *testing.T) {
		attackPathsByExtension := buildAttackPathsByExtension(nil)
		require.Empty(t, attackPathsByExtension)
	})
}

func Test_deduplicateKinds(t *testing.T) {
	kinds := graph.Kinds{
		graph.StringKind("A"),
		graph.StringKind("B"),
		graph.StringKind("A"),
		graph.StringKind("C"),
		graph.StringKind("B"),
	}

	deduplicatedKinds := deduplicateKinds(kinds)

	require.Len(t, deduplicatedKinds, 3)
	require.Equal(t, "A", deduplicatedKinds[0].String())
	require.Equal(t, "B", deduplicatedKinds[1].String())
	require.Equal(t, "C", deduplicatedKinds[2].String())
}

func TestRewriter_Enter_SingleExtensionShortcutExpands(t *testing.T) {
	var (
		rewriter = NewRewriter(testRelationships())
		pattern  = &cypher.RelationshipPattern{
			Kinds: graph.Kinds{graph.StringKind("AZURE_ATTACK_PATHS")},
		}
	)

	rewriter.Enter(pattern)

	require.True(t, rewriter.HasRelationshipTypeShortcut)
	require.ElementsMatch(t, graph.Kinds{graph.StringKind("AZMemberOf"), graph.StringKind("AZContains")}, pattern.Kinds)
}

func TestRewriter_Enter_MultipleShortcutsConcatenate(t *testing.T) {
	var (
		rewriter = NewRewriter(testRelationships())
		pattern  = &cypher.RelationshipPattern{
			Kinds: graph.Kinds{
				graph.StringKind("AZURE_ATTACK_PATHS"),
				graph.StringKind("AD_ATTACK_PATHS"),
			},
		}
	)

	rewriter.Enter(pattern)

	require.True(t, rewriter.HasRelationshipTypeShortcut)
	require.ElementsMatch(t, graph.Kinds{
		graph.StringKind("AZMemberOf"),
		graph.StringKind("AZContains"),
		graph.StringKind("MemberOf"),
		graph.StringKind("Contains"),
	}, pattern.Kinds)
}

func TestRewriter_Enter_MixedLiteralAndShortcutPreservesLiteral(t *testing.T) {
	var (
		rewriter = NewRewriter(testRelationships())
		pattern  = &cypher.RelationshipPattern{
			Kinds: graph.Kinds{
				graph.StringKind("HasSession"),
				graph.StringKind("AZURE_ATTACK_PATHS"),
			},
		}
	)

	rewriter.Enter(pattern)

	require.True(t, rewriter.HasRelationshipTypeShortcut)
	require.ElementsMatch(t, graph.Kinds{
		graph.StringKind("HasSession"),
		graph.StringKind("AZMemberOf"),
		graph.StringKind("AZContains"),
	}, pattern.Kinds)
}

func TestRewriter_Enter_AllAttackPathsExpandsToUnion(t *testing.T) {
	var (
		rewriter = NewRewriter(testRelationships())
		pattern  = &cypher.RelationshipPattern{
			Kinds: graph.Kinds{graph.StringKind("ALL_ATTACK_PATHS")},
		}
	)

	rewriter.Enter(pattern)

	require.True(t, rewriter.HasRelationshipTypeShortcut)
	require.ElementsMatch(t, graph.Kinds{
		graph.StringKind("AZMemberOf"),
		graph.StringKind("AZContains"),
		graph.StringKind("MemberOf"),
		graph.StringKind("Contains"),
	}, pattern.Kinds)
}

func TestRewriter_Enter_DeduplicatesOverlappingKinds(t *testing.T) {
	var (
		relationships = model.GraphSchemaRelationshipKindsWithNamedSchema{
			{Name: "Shared", SchemaName: "Ext1", IsTraversable: true},
			{Name: "OnlyExt1", SchemaName: "Ext1", IsTraversable: true},
			{Name: "Shared", SchemaName: "Ext2", IsTraversable: true},
			{Name: "OnlyExt2", SchemaName: "Ext2", IsTraversable: true},
		}
		rewriter = NewRewriter(relationships)
		pattern  = &cypher.RelationshipPattern{
			Kinds: graph.Kinds{
				graph.StringKind("EXT1_ATTACK_PATHS"),
				graph.StringKind("EXT2_ATTACK_PATHS"),
				graph.StringKind("OnlyExt1"),
			},
		}
	)

	rewriter.Enter(pattern)

	require.True(t, rewriter.HasRelationshipTypeShortcut)
	require.Len(t, pattern.Kinds, 3)
	require.ElementsMatch(t, graph.Kinds{
		graph.StringKind("Shared"),
		graph.StringKind("OnlyExt1"),
		graph.StringKind("OnlyExt2"),
	}, pattern.Kinds)
}

func TestRewriter_Enter_NoShortcutLeavesKindsUntouched(t *testing.T) {
	var (
		rewriter      = NewRewriter(testRelationships())
		originalKinds = graph.Kinds{
			graph.StringKind("HasSession"),
			graph.StringKind("MemberOf"),
		}
		pattern = &cypher.RelationshipPattern{Kinds: originalKinds}
	)

	rewriter.Enter(pattern)

	require.False(t, rewriter.HasRelationshipTypeShortcut)
	require.Equal(t, originalKinds, pattern.Kinds)
}
