//! Layered layout of a dependency graph, computed server-side so the page
//! script only maps `(layer, order)` to pixels.
//!
//! `edges` point from a node to what it depends on. A node's layer is the
//! longest dependency path below it (sinks — data requirements, external
//! definitions — are layer 0); the order within a layer comes from a few
//! barycenter sweeps, which keeps most edges short and uncrossed.

use std::collections::HashMap;

/// `(layer, order)` for each of `n` nodes, and the number of layers.
pub(crate) fn layered(n: usize, edges: &[(usize, usize)]) -> (Vec<(u32, u32)>, u32) {
    if n == 0 {
        return (Vec::new(), 0);
    }
    let mut deps: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut users: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &(from, to) in edges {
        if from < n && to < n && from != to {
            deps[from].push(to);
            users[to].push(from);
        }
    }
    // Longest path to a sink, iteratively (graphs may be deep); a node on a
    // cycle is cut where the walk meets it again.
    let mut layer: Vec<Option<u32>> = vec![None; n];
    let mut on_stack = vec![false; n];
    for root in 0..n {
        if layer[root].is_some() {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        on_stack[root] = true;
        while let Some(top) = stack.last_mut() {
            let node = top.0;
            if let Some(&dep) = deps[node].get(top.1) {
                top.1 += 1;
                if layer[dep].is_none() && !on_stack[dep] {
                    on_stack[dep] = true;
                    stack.push((dep, 0));
                }
                continue;
            }
            let l = deps[node]
                .iter()
                .filter_map(|d| layer[*d])
                .map(|l| l + 1)
                .max()
                .unwrap_or(0);
            layer[node] = Some(l);
            on_stack[node] = false;
            stack.pop();
        }
    }
    let layer: Vec<u32> = layer.into_iter().map(|l| l.unwrap_or(0)).collect();
    let layers = layer.iter().max().copied().unwrap_or(0) + 1;
    let mut rows: Vec<Vec<usize>> = vec![Vec::new(); layers as usize];
    for (i, l) in layer.iter().enumerate() {
        rows[*l as usize].push(i);
    }
    let mut pos: HashMap<usize, f64> = HashMap::new();
    let place = |rows: &Vec<Vec<usize>>, pos: &mut HashMap<usize, f64>| {
        for row in rows {
            for (i, node) in row.iter().enumerate() {
                pos.insert(*node, i as f64);
            }
        }
    };
    place(&rows, &mut pos);
    for sweep in 0..6 {
        // Alternate: order by users (from the layer above), then by deps.
        let upward = sweep % 2 == 0;
        let range: Vec<usize> = if upward {
            (0..rows.len()).rev().collect()
        } else {
            (0..rows.len()).collect()
        };
        for r in range {
            let neighbours = if upward { &users } else { &deps };
            let mut keyed: Vec<(f64, usize)> = rows[r]
                .iter()
                .map(|&node| {
                    let ns = &neighbours[node];
                    let key = if ns.is_empty() {
                        pos[&node]
                    } else {
                        ns.iter().map(|x| pos[x]).sum::<f64>() / ns.len() as f64
                    };
                    (key, node)
                })
                .collect();
            keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            rows[r] = keyed.into_iter().map(|(_, node)| node).collect();
            for (i, node) in rows[r].iter().enumerate() {
                pos.insert(*node, i as f64);
            }
        }
    }
    let mut out = vec![(0u32, 0u32); n];
    for (l, row) in rows.iter().enumerate() {
        for (i, node) in row.iter().enumerate() {
            out[*node] = (l as u32, i as u32);
        }
    }
    (out, layers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sinks_are_layer_zero_and_users_sit_above_them() {
        // 0 -> 1 -> 2, 0 -> 2, 3 -> 2
        let (pos, layers) = layered(4, &[(0, 1), (1, 2), (0, 2), (3, 2)]);
        assert_eq!(layers, 3);
        assert_eq!(pos[2].0, 0);
        assert_eq!(pos[1].0, 1);
        assert_eq!(pos[3].0, 1);
        assert_eq!(pos[0].0, 2);
        // Orders within a layer are a permutation.
        let mut l1: Vec<u32> = [pos[1].1, pos[3].1].to_vec();
        l1.sort();
        assert_eq!(l1, vec![0, 1]);
    }

    #[test]
    fn cycles_terminate() {
        let (pos, layers) = layered(3, &[(0, 1), (1, 2), (2, 0)]);
        assert_eq!(pos.len(), 3);
        assert!(layers >= 1);
    }

    #[test]
    fn deep_chains_do_not_overflow() {
        let n = 20_000;
        let edges: Vec<(usize, usize)> = (0..n - 1).map(|i| (i, i + 1)).collect();
        let (pos, layers) = layered(n, &edges);
        assert_eq!(layers as usize, n);
        assert_eq!(pos[0].0 as usize, n - 1);
    }
}
