// SPDX-License-Identifier: AGPL-3.0-only
// The helpers build JSON values that the `json!` macro borrows, so they take them by value.
#![allow(clippy::needless_pass_by_value)]
use super::{Named, bounds_of, supertraits_of};
use serde_json::{Value, json};

fn path(id: u64, args: Value) -> Value {
    json!({"resolved_path": {"path": "x", "id": id, "args": args}})
}

fn named(ty: &Value) -> Named {
    let mut found = Named::default();
    found.add_type(ty).expect("reads");
    found
}

fn type_argument(inner: Value) -> Value {
    json!({"angle_bracketed": {"args": [{"type": inner}], "constraints": []}})
}

#[test]
fn a_type_wrapped_in_a_path_argument_is_named() {
    let ty = path(1, type_argument(path(7, Value::Null)));
    assert_eq!(named(&ty).items, [1, 7]);
}

#[test]
fn references_slices_arrays_tuples_and_pointers_are_looked_through() {
    let target = path(7, Value::Null);
    let shapes = [
        json!({"borrowed_ref": {"lifetime": null, "is_mutable": false, "type": target}}),
        json!({"slice": target}),
        json!({"array": {"type": target, "len": "2"}}),
        json!({"tuple": [{"primitive": "u8"}, target]}),
        json!({"raw_pointer": {"is_mutable": false, "type": target}}),
    ];
    for shape in shapes {
        assert_eq!(named(&shape).items, [7], "{shape}");
    }
}

#[test]
fn a_function_pointer_names_its_inputs_and_its_output() {
    let ty = json!({"function_pointer": {"sig": {
        "inputs": [["a", path(3, Value::Null)]],
        "output": path(7, Value::Null),
        "is_c_variadic": false
    }, "generic_params": [], "header": {}}});
    assert_eq!(named(&ty).items, [3, 7]);
}

#[test]
fn an_impl_trait_with_an_associated_type_names_the_trait_and_the_output() {
    let bound = json!({"trait_bound": {"trait": {"path": "Future", "id": 4, "args": {
        "angle_bracketed": {"args": [], "constraints": [
            {"name": "Output", "args": null, "binding": {"equality": {"type": path(7, Value::Null)}}}
        ]}
    }}, "generic_params": [], "modifier": "none"}});
    let found = named(&json!({"impl_trait": [bound]}));
    assert_eq!(found.bounds, [4]);
    assert_eq!(found.items, [7]);
}

#[test]
fn a_dyn_trait_with_a_closure_signature_names_its_output() {
    let ty = json!({"dyn_trait": {"traits": [{"trait": {"path": "Fn", "id": 5, "args": {
        "parenthesized": {"inputs": [], "output": path(7, Value::Null)}
    }}, "generic_params": []}], "lifetime": null}});
    let found = named(&ty);
    assert_eq!(found.bounds, [5]);
    assert_eq!(found.items, [7]);
}

#[test]
fn a_projection_of_self_is_recorded_by_name() {
    let ty = json!({"qualified_path": {
        "name": "Output", "args": null,
        "self_type": {"generic": "Self"},
        "trait": {"path": "Tr", "id": 9, "args": null}
    }});
    let found = named(&ty);
    assert_eq!(found.projections, ["Output"]);
    assert_eq!(found.generics, ["Self"]);
    assert_eq!(found.items, [9]);
}

#[test]
fn a_generic_parameter_is_named_by_its_identifier() {
    assert_eq!(named(&json!({"generic": "R"})).generics, ["R"]);
}

#[test]
fn an_unknown_type_variant_stops_the_read_instead_of_being_skipped() {
    let mut found = Named::default();
    let error = found
        .add_type(&json!({"never_seen_before": 1}))
        .expect_err("refused");
    assert!(error.to_string().contains("unknown variant"), "{error}");
}

#[test]
fn an_unknown_generic_argument_or_bound_variant_stops_the_read() {
    let mut found = Named::default();
    let argument = path(
        1,
        json!({"angle_bracketed": {"args": [{"weird": 1}], "constraints": []}}),
    );
    assert!(found.add_type(&argument).is_err());
    let bound = json!({"impl_trait": [{"weird_bound": {}}]});
    assert!(found.add_type(&bound).is_err());
    let args = path(1, json!({"weird_args": {}}));
    assert!(found.add_type(&args).is_err());
}

fn trait_bound(id: u64, modifier: &str) -> Value {
    json!({"trait_bound": {"trait": {"path": "T", "id": id, "args": null},
        "generic_params": [], "modifier": modifier}})
}

#[test]
fn bounds_come_from_the_parameter_and_from_where_clauses() {
    let generics = json!({
        "params": [
            {"name": "R", "kind": {"type": {"bounds": [trait_bound(1, "none")], "default": null, "is_synthetic": false}}},
            {"name": "'a", "kind": {"lifetime": {"outlives": []}}},
            {"name": "S", "kind": {"type": {"bounds": [trait_bound(9, "maybe")], "default": null, "is_synthetic": false}}}
        ],
        "where_predicates": [
            {"bound_predicate": {"type": {"generic": "R"}, "bounds": [trait_bound(2, "none")], "generic_params": []}},
            {"bound_predicate": {"type": path(3, Value::Null), "bounds": [trait_bound(4, "none")], "generic_params": []}}
        ]
    });
    let found = bounds_of(&generics).expect("reads");
    assert_eq!(found["R"], [1, 2]);
    assert!(found["S"].is_empty(), "a ?Sized bound is not a requirement");
    assert!(!found.contains_key("'a"));
}

#[test]
fn an_unknown_where_predicate_stops_the_read() {
    let generics = json!({"params": [], "where_predicates": [{"mystery": {}}]});
    assert!(bounds_of(&generics).is_err());
}

#[test]
fn supertraits_are_the_bounds_of_the_trait_and_of_self() {
    let body = json!({
        "bounds": [trait_bound(1, "none")],
        "generics": {"params": [], "where_predicates": [
            {"bound_predicate": {"type": {"generic": "Self"}, "bounds": [trait_bound(2, "none")], "generic_params": []}}
        ]}
    });
    assert_eq!(supertraits_of(&body).expect("reads"), [1, 2]);
}
