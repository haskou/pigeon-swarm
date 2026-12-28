#[cfg(feature = "webonly")]
use web_sys::Node;

pub const SLEDGEHAMMER_JS: &str = GENERATED_JS;

#[cfg(feature = "webonly")]
#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    pub type BaseInterpreter;

    #[wasm_bindgen(method)]
    pub fn initialize(this: &BaseInterpreter, root: Node, handler: &js_sys::Function);

    #[wasm_bindgen(method, js_name = "saveTemplate")]
    pub fn save_template(this: &BaseInterpreter, nodes: Vec<Node>, tmpl_id: u16);

    #[wasm_bindgen(method)]
    pub fn hydrate(this: &BaseInterpreter, ids: Vec<u32>, under: Vec<Node>);

    #[wasm_bindgen(method, js_name = "getNode")]
    pub fn get_node(this: &BaseInterpreter, id: u32) -> Node;

    #[wasm_bindgen(method, js_name = "pushRoot")]
    pub fn push_root(this: &BaseInterpreter, node: Node);
}

// Note that this impl is for the sledgehammer interpreter to allow us dropping down to the base interpreter
// During hydration and initialization we need to the base interpreter methods
#[cfg(feature = "webonly")]
impl Interpreter {
    /// Convert the interpreter to its baseclass, giving
    pub fn base(&self) -> &BaseInterpreter {
        use wasm_bindgen::prelude::JsCast;
        self.js_channel().unchecked_ref()
    }
}

/// Pigeon Swarm patch: the channel keeps the capacity of its buffers after `reset`, and
/// `reset` only sets their length to zero. The bytes of the last batch, every text node and
/// attribute value of the window among them (a shown seed too), stayed in that capacity until the
/// next batch overwrote them. This wipes the whole capacity, then resets.
#[cfg(not(feature = "webonly"))]
impl Interpreter {
    /// Resets the channel as `reset` does, and zeroes every byte of capacity of its message and
    /// string buffers first.
    pub fn wipe_and_reset(&mut self) {
        use zeroize::Zeroize;
        self.reset();
        self.msg.zeroize();
        self.str_buffer.zeroize();
    }
}

#[sledgehammer_bindgen::bindgen(module)]
mod js {
    // Extend the web base class
    const BASE: &str = "./src/js/core.js";

    /// The interpreter extends the core interpreter which contains the state for the interpreter along with some functions that all platforms use like `AppendChildren`.
    #[extends(BaseInterpreter)]
    pub struct Interpreter;

    fn push_root(root: u32) {
        "{this.pushRoot(this.nodes[$root$]);}"
    }
    fn append_children(id: u32, many: u16) {
        "{this.appendChildren($id$, $many$);}"
    }
    fn pop_root() {
        "{this.stack.pop();}"
    }
    fn replace_with(id: u32, n: u16) {
        "{const root = this.nodes[$id$]; let els = this.stack.splice(this.stack.length-$n$); if (root.listening) { this.removeAllNonBubblingListeners(root); } root.replaceWith(...els);}"
    }
    fn insert_after(id: u32, n: u16) {
        "{let node = this.nodes[$id$];node.after(...this.stack.splice(this.stack.length-$n$));}"
    }
    fn insert_before(id: u32, n: u16) {
        "{let node = this.nodes[$id$];node.before(...this.stack.splice(this.stack.length-$n$));}"
    }
    fn remove(id: u32) {
        "{let node = this.nodes[$id$]; if (node !== undefined) { if (node.listening) { this.removeAllNonBubblingListeners(node); } node.remove(); }}"
    }
    fn create_raw_text(text: &str) {
        "{this.stack.push(document.createTextNode($text$));}"
    }
    fn create_text_node(text: &str, id: u32) {
        "{let node = document.createTextNode($text$); this.nodes[$id$] = node; this.stack.push(node);}"
    }
    fn create_placeholder(id: u32) {
        "{let node = document.createComment('placeholder'); this.stack.push(node); this.nodes[$id$] = node;}"
    }

    fn new_event_listener(event_name: &str<u8, evt>, id: u32, bubbles: u8) {
        r#"
            const node = this.nodes[id];
            if(node.listening){node.listening += 1;}else{node.listening = 1;}
            node.setAttribute('data-dioxus-id', `\${id}`);
            this.createListener($event_name$, node, $bubbles$);
        "#
    }
    fn remove_event_listener(event_name: &str<u8, evt>, id: u32, bubbles: u8) {
        "{let node = this.nodes[$id$]; node.listening -= 1; node.removeAttribute('data-dioxus-id'); this.removeListener(node, $event_name$, $bubbles$);}"
    }
    fn set_text(id: u32, text: &str) {
        "{this.nodes[$id$].textContent = $text$;}"
    }
    fn set_attribute(id: u32, field: &str<u8, attr>, value: &str, ns: &str<u8, ns_cache>) {
        "{let node = this.nodes[$id$]; this.setAttributeInner(node, $field$, $value$, $ns$);}"
    }
    fn remove_attribute(id: u32, field: &str<u8, attr>, ns: &str<u8, ns_cache>) {
        r#"{
            let node = this.nodes[$id$];
            if (!ns) {
                switch (field) {
                    case "value":
                        node.value = "";
                        node.removeAttribute("value");
                        break;
                    case "checked":
                        node.checked = false;
                        break;
                    case "selected":
                        node.selected = false;
                        break;
                    case "dangerous_inner_html":
                        node.innerHTML = "";
                        break;
                    default:
                        node.removeAttribute(field);
                        break;
                }
            } else if (ns == "style") {
                node.style.removeProperty(field);
            } else {
                node.removeAttributeNS(ns, field);
            }
        }"#
    }
    fn assign_id(ptr: u32, len: u8, id: u32) {
        "{this.nodes[$id$] = this.loadChild($ptr$, $len$);}"
    }
    fn replace_placeholder(ptr: u32, len: u8, n: u16) {
        "{let els = this.stack.splice(this.stack.length - $n$); let node = this.loadChild($ptr$, $len$); node.replaceWith(...els);}"
    }
    fn load_template(tmpl_id: u16, index: u16, id: u32) {
        "{let node = this.templates[$tmpl_id$][$index$].cloneNode(true); this.nodes[$id$] = node; this.stack.push(node);}"
    }

    #[cfg(feature = "binary-protocol")]
    fn append_children_to_top(many: u16) {
        "{
            let root = this.stack[this.stack.length-many-1];
            let els = this.stack.splice(this.stack.length-many);
            for (let k = 0; k < many; k++) {
                root.appendChild(els[k]);
            }
        }"
    }

    #[cfg(feature = "binary-protocol")]
    fn set_top_attribute(field: &str<u8, attr>, value: &str, ns: &str<u8, ns_cache>) {
        "{this.setAttributeInner(this.stack[this.stack.length-1], $field$, $value$, $ns$);}"
    }

    #[cfg(feature = "binary-protocol")]
    fn add_placeholder() {
        "{let node = document.createComment('placeholder'); this.stack.push(node);}"
    }

    #[cfg(feature = "binary-protocol")]
    fn create_element(element: &'static str<u8, el>) {
        "{this.stack.push(document.createElement($element$))}"
    }

    #[cfg(feature = "binary-protocol")]
    fn create_element_ns(element: &'static str<u8, el>, ns: &'static str<u8, namespace>) {
        "{this.stack.push(document.createElementNS($ns$, $element$))}"
    }

    #[cfg(feature = "binary-protocol")]
    fn add_templates(tmpl_id: u16, len: u16) {
        "{this.templates[$tmpl_id$] = this.stack.splice(this.stack.length-$len$);}"
    }

    #[cfg(feature = "binary-protocol")]
    fn foreign_event_listener(event: &str<u8, evt>, id: u32, bubbles: u8) {
        r#"
    bubbles = bubbles == 1;
    let this_node = this.nodes[id];
    if(this_node.listening){
        this_node.listening += 1;
    } else {
        this_node.listening = 1;
    }
    this_node.setAttribute('data-dioxus-id', `\${id}`);
    const event_name = $event$;

    // if this is a mounted listener, we send the event immediately
    if (event_name === "mounted") {
        window.ipc.postMessage(
            this.sendSerializedEvent({
                name: event_name,
                element: id,
                data: null,
                bubbles,
            })
        );
    } else {
        this.createListener(event_name, this_node, bubbles, (event) => {
            this.handler(event, event_name, bubbles);
        });
    }"#
    }

    /// Assign the ID
    #[cfg(feature = "binary-protocol")]
    fn assign_id_ref(array: &[u8], id: u32) {
        "{this.nodes[$id$] = this.loadChild($array$);}"
    }

    #[cfg(feature = "binary-protocol")]
    fn replace_placeholder_ref(array: &[u8], n: u16) {
        "{let els = this.stack.splice(this.stack.length - $n$); let node = this.loadChild($array$); node.replaceWith(...els);}"
    }
}

#[cfg(all(test, not(feature = "webonly")))]
mod wipe_tests {
    use super::*;

    const PLANTED: &str = "PLANTED SEED abcd efgh ijkl mnop";

    /// The bytes of the whole capacity of a buffer: a live allocation, read before it is freed.
    fn capacity_bytes(buffer: &[u8], capacity: usize) -> Vec<u8> {
        // SAFETY: `capacity` bytes are allocated at the pointer; every byte of it was written
        // by the channel or by the wipe.
        unsafe { std::slice::from_raw_parts(buffer.as_ptr(), capacity) }.to_vec()
    }

    fn holds_planted(bytes: &[u8]) -> bool {
        bytes
            .windows(PLANTED.len())
            .any(|window| window == PLANTED.as_bytes())
    }

    fn channel_with_planted_text() -> Interpreter {
        let mut channel = Interpreter::default();
        channel.create_raw_text(PLANTED);
        channel.set_text(7, PLANTED);
        let exported: Vec<u8> = channel.export_memory().collect();
        assert!(holds_planted(&exported), "the batch carries the text");
        channel
    }

    #[test]
    fn reset_alone_leaves_the_text_in_the_capacity() {
        // Positive control: the residue this patch removes.
        let mut channel = channel_with_planted_text();
        channel.reset();
        let left = capacity_bytes(&channel.str_buffer, channel.str_buffer.capacity());
        assert!(holds_planted(&left));
    }

    #[test]
    fn the_wipe_zeroes_the_whole_capacity_of_both_buffers() {
        let mut channel = channel_with_planted_text();
        let (string_capacity, message_capacity) =
            (channel.str_buffer.capacity(), channel.msg.capacity());
        let (string_pointer, message_pointer) = (channel.str_buffer.as_ptr(), channel.msg.as_ptr());
        channel.wipe_and_reset();
        assert!(channel.str_buffer.is_empty() && channel.msg.is_empty());
        // The wipe keeps the allocations, so the same capacity is read again.
        assert_eq!(channel.str_buffer.as_ptr(), string_pointer);
        assert_eq!(channel.msg.as_ptr(), message_pointer);
        let string = capacity_bytes(&channel.str_buffer, string_capacity);
        let message = capacity_bytes(&channel.msg, message_capacity);
        assert!(string.iter().all(|byte| *byte == 0), "{string:?}");
        assert!(message.iter().all(|byte| *byte == 0), "{message:?}");
    }

    #[cfg(feature = "binary-protocol")]
    #[test]
    fn the_export_of_a_batch_leaves_no_text_in_the_channel() {
        // The path the desktop runtime takes: `MutationState::export_memory`.
        let mut state = crate::MutationState::default();
        state.channel().create_raw_text(PLANTED);
        let bytes = state.export_memory();
        assert!(holds_planted(&bytes));
        let channel = state.channel();
        let string = capacity_bytes(&channel.str_buffer, channel.str_buffer.capacity());
        assert!(channel.str_buffer.capacity() >= PLANTED.len());
        assert!(string.iter().all(|byte| *byte == 0), "{string:?}");
    }
}
