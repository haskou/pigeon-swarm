// SPDX-License-Identifier: AGPL-3.0-only
//! The text of item signatures: list lines and the types a signature names.

use syn::{Fields, FnArg, Generics, ReturnType, Signature};

use super::super::text::compact;

/// `fn <prefix>name(args)->ret`, keeping any `const`/`async` qualifier in front.
pub(super) fn fn_line(prefix: &str, signature: &Signature) -> String {
    let text = compact(signature);
    match text.find("fn ") {
        Some(index) => format!("{}fn {prefix}{}", &text[..index], &text[index + 3..]),
        None => format!("fn {prefix}{text}"),
    }
}

/// The parameters and where clause of `generics`, as text.
pub(super) fn generics_text(generics: &Generics) -> String {
    format!("{} {}", compact(generics), compact(&generics.where_clause))
}

/// The types of a signature (not the argument names, which are not paths).
pub(super) fn signature_types(signature: &Signature) -> String {
    let mut parts = vec![generics_text(&signature.generics)];
    for input in &signature.inputs {
        parts.push(match input {
            FnArg::Receiver(receiver) => compact(&receiver.ty),
            FnArg::Typed(typed) => compact(&typed.ty),
        });
    }
    if let ReturnType::Type(_, ty) = &signature.output {
        parts.push(compact(ty));
    }
    parts.join(" ")
}

/// The types of a struct or variant's fields (not their names).
pub(super) fn field_types(fields: &Fields) -> String {
    fields
        .iter()
        .map(|field| compact(&field.ty))
        .collect::<Vec<_>>()
        .join(" ")
}
