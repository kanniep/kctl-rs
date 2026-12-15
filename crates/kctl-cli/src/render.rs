//! Plain-text rendering for non-TUI CLI output (tables land with adapters in M1+).

use kctl_core::scope::{HierarchyNode, NodeKind, ScopeSpec, ScopeTree};

/// Render the resolved Org -> Folder -> Project hierarchy with a summary footer.
pub fn print_scope_tree(tree: &ScopeTree, spec: &ScopeSpec) {
    for root in &tree.roots {
        print_node(root, 0);
    }
    let folders = tree.roots.iter().map(count_folders).sum::<usize>();
    println!(
        "\n{} projects, {} folders — scope: {}{}",
        tree.projects.len(),
        folders,
        spec.label(),
        spec.env_mode
            .as_ref()
            .map(|m| format!(" (mode: {m})"))
            .unwrap_or_default()
    );
}

fn print_node(node: &HierarchyNode, depth: usize) {
    let indent = "  ".repeat(depth);
    match node.kind {
        NodeKind::Org => println!("{indent}{} [org]", node.display_name),
        NodeKind::Folder => println!("{indent}{} [folder {}]", node.display_name, node.id),
        NodeKind::Project => println!("{indent}{} [project]", node.id),
    }
    for child in &node.children {
        print_node(child, depth + 1);
    }
}

fn count_folders(node: &HierarchyNode) -> usize {
    let own = usize::from(node.kind == NodeKind::Folder);
    own + node.children.iter().map(count_folders).sum::<usize>()
}
