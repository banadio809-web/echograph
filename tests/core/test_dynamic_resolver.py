"""Gap 6 tests: dynamic callable/include/OOP resolution (no PHP needed)."""
import json, sys, unittest
from pathlib import Path
PKG_ROOT=Path(__file__).resolve().parents[2]
if str(PKG_ROOT) not in sys.path: sys.path.insert(0,str(PKG_ROOT))
from cog3_graph.dynamic_resolver import (class_hierarchy, resolve_calls, evaluate_include,
    build_autoload_map, resolve_class_to_file, parse_callable_expr, parse_callable_assignments, callable_at)

SYMBOLS=[
 {"fqname":"App\\Base","type":"class"},{"fqname":"App\\Base::greet","type":"method"},{"fqname":"App\\Base::check","type":"method"},
 {"fqname":"App\\Traits\\Helper","type":"trait"},{"fqname":"App\\Traits\\Helper::clean","type":"method"},
 {"fqname":"App\\Child","type":"class"},{"fqname":"App\\Child::run","type":"method"},
 {"fqname":"App\\Other","type":"class"},{"fqname":"App\\Other::greet","type":"method"},
 {"fqname":"App\\Invokable","type":"class"},{"fqname":"App\\Invokable::__invoke","type":"method"},
 {"fqname":"App\\my_fn","type":"function"},
]
INH=[{"child":"App\\Child","parent":"App\\Base","kind":"extends"},
     {"child":"App\\Child","parent":"App\\Traits\\Helper","kind":"use"}]
SRC="<?php\n$fn='App\\\\Base::greet'; $fn();\n$obj=new App\\Invokable(); $obj();\n"

def one(rec):
    return resolve_calls([rec], SYMBOLS, INH)[0]

class TestDynamicResolver(unittest.TestCase):
    def test_call_user_func_literal(self):
        r=resolve_calls([{"caller":"App\\Child::run","raw_callee":"call_user_func","arguments":["'App\\\\Base::check'"],"line":1,"file":"a.php"}],SYMBOLS,INH)[0]
        self.assertEqual(r["status"],"resolved"); self.assertEqual(r["callees"],["App\\Base::check"])
    def test_call_user_func_array_literal(self):
        r=resolve_calls([{"caller":"App\\Child::run","raw_callee":"call_user_func_array","arguments":["['App\\\\Base','greet']","[]"],"line":2,"file":"a.php"}],SYMBOLS,INH)[0]
        self.assertEqual(r["status"],"resolved"); self.assertEqual(r["callees"],["App\\Base::greet"])
    def test_variable_function_assignment(self):
        r=resolve_calls([{"caller":"App\\Child::run","raw_callee":"$fn","arguments":[],"line":5,"file":"a.php","source":"<?php\n$fn='App\\\\my_fn';\n$fn();"}],SYMBOLS,INH)[0]
        self.assertEqual(r["status"],"resolved"); self.assertIn("my_fn",r["callees"][0])
    def test_first_class_and_array_var(self):
        a=parse_callable_assignments("<?php $cb=['App\\\\Base','check']; $f=strlen(...);",current_class="App\\Child")
        self.assertEqual(callable_at(a,"cb",1),"App\\Base::check")
        self.assertEqual(callable_at(a,"f",1),"strlen")
        self.assertEqual(parse_callable_expr("[$this, 'greet']",current_class="App\\Child"),"App\\Child::greet")
    def test_invokable(self):
        r=resolve_calls([{"caller":"App\\Child::run","raw_callee":"$obj","line":3,"file":"a.php","source":SRC}],SYMBOLS,INH)[0]
        self.assertEqual(r["status"],"resolved"); self.assertEqual(r["callees"],["App\\Invokable::__invoke"])
    def test_ambiguous_method(self):
        r=one({"caller":"App\\Child::run","raw_callee":"$x->greet","line":1,"file":"a.php"})
        self.assertEqual(r["status"],"ambiguous"); self.assertGreaterEqual(len(r["callees"]),2)
    def test_unique_method_rescue(self):
        r=one({"caller":"App\\Child::run","raw_callee":"$x->clean","line":1,"file":"a.php"})
        # clean only on trait (flattened in Child not $x) -> unique symbol App\Traits\Helper::clean
        self.assertEqual(r["status"],"resolved")
    def test_this_inherited_and_trait(self):
        r=one({"caller":"App\\Child::run","raw_callee":"$this->greet","line":1,"file":"a.php"})
        self.assertEqual(r["status"],"resolved"); self.assertEqual(r["callees"],["App\\Base::greet"])
        r2=one({"caller":"App\\Child::run","raw_callee":"$this->clean","line":2,"file":"a.php"})
        self.assertEqual(r2["status"],"resolved"); self.assertEqual(r2["callees"],["App\\Traits\\Helper::clean"])
    def test_parent_resolves(self):
        r=one({"caller":"App\\Child::run","raw_callee":"parent::check","line":1,"file":"a.php"})
        self.assertEqual(r["status"],"resolved"); self.assertEqual(r["callees"],["App\\Base::check"])
    def test_hierarchy_trait_flattening(self):
        h=class_hierarchy(SYMBOLS,INH)
        self.assertEqual(h["App\\Child"]["methods"]["clean"],"App\\Child")
        self.assertEqual(h["App\\Child"]["trait_origins"]["clean"],"App\\Traits\\Helper")
        self.assertIn("App\\Base",h["App\\Child"]["ancestors"])
    def test_include_dir_concat(self):
        r=evaluate_include("__DIR__ . '/inc.php'",{"__DIR__":"/plugin/sub","plugin_root":"/plugin"})
        self.assertEqual(r["status"],"resolved_plugin_relative"); self.assertFalse(r["is_dynamic_unresolved"])
    def test_include_constant(self):
        r=evaluate_include("MY_BASE . 'callbacks.php'",{"constants":{"MY_BASE":"/plugin/"},"plugin_root":"/plugin"})
        self.assertIn(r["status"],("resolved_constant","resolved_plugin_relative")); self.assertEqual(r["target_path"],"callbacks.php")
        r2=evaluate_include("MY_REL . 'x.php'",{"constants":{"MY_REL":"inc/"},"plugin_root":"/plugin"})
        self.assertEqual(r2["status"],"resolved_constant")
    def test_include_dynamic_unresolved(self):
        r=evaluate_include("$_GET['template']",{"plugin_root":"/plugin"})
        self.assertEqual(r["status"],"dynamic_unresolved"); self.assertTrue(r["is_dynamic_unresolved"])
    def test_include_unsafe(self):
        r=evaluate_include("__DIR__ . '/../../../outside.php'",{"__DIR__":"/plugin","plugin_root":"/plugin"})
        self.assertEqual(r["status"],"unsafe_or_out_of_root")
        r2=evaluate_include("'../secret.php'",{"plugin_root":"/plugin"})
        self.assertEqual(r2["status"],"unsafe_or_out_of_root")
    def test_autoload_psr4(self):
        m=build_autoload_map([json.dumps({"autoload":{"psr-4":{"App\\\\": "src/"}}})])
        self.assertEqual(resolve_class_to_file("App\\Services\\Foo",m),"src/Services/Foo.php")
        self.assertEqual(resolve_class_to_file("App\\Foo",m),"src/Foo.php")

if __name__=="__main__": unittest.main()