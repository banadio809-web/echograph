# eg-fixture-authz-safe

Sandbox only. Never install on a production or public site.

Pair: authz-notice-option. Variant: safe. Version: 1.0.1.
Class: unauthorized_state_write. Actor: subscriber. Entrypoint: wp_ajax_eg_fixture_update_notice.
Source: message. Sink: update_option. Context: option_value.
Guard expectation: capability_and_nonce. Expected EchoGraph state:
refuted.

Manual verification in the runtime_lab sandbox: install and
activate this fixture alone, never together with its pair, since
both register the same hooks. Exercise the entrypoint as the
actor above with a benign value, then with the probe family for
the option_value context from policies/echograph/payload_families.json.
Vulnerable variant: the oracle effect appears. Safe variant: the
sink is still reached and controlled, but the effect does not.
That distinction is the point: refuted requires reach plus
control plus no grammar or state effect.
