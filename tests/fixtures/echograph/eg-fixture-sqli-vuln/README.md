# eg-fixture-sqli-vuln

Sandbox only. Never install on a production or public site.

Pair: sqli-search. Variant: vulnerable. Version: 1.0.0.
Class: sqli. Actor: anonymous. Entrypoint: wp_ajax_nopriv_eg_fixture_search.
Source: q. Sink: wpdb::get_results. Context: sql_literal.
Guard expectation: none_observed. Expected EchoGraph state:
proven.

Manual verification in the runtime_lab sandbox: install and
activate this fixture alone, never together with its pair, since
both register the same hooks. Exercise the entrypoint as the
actor above with a benign value, then with the probe family for
the sql_literal context from policies/echograph/payload_families.json.
Vulnerable variant: the oracle effect appears. Safe variant: the
sink is still reached and controlled, but the effect does not.
That distinction is the point: refuted requires reach plus
control plus no grammar or state effect.
