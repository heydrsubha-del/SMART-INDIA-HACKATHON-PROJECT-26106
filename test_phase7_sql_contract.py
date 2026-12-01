import re
import unittest
from pathlib import Path
import operator_profiles as P
import operator_shared_intel as SH

ROOT=Path(__file__).parent
SQL=(ROOT/"supabase/migrations/20261201204522_operator_shared_intel_phase7.sql").read_text(encoding="utf-8-sig")
PRIVATE_RLS_SQL=(ROOT/"supabase/migrations/20261201210812_enable_private_operator_rls.sql").read_text(encoding="utf-8-sig")

def vals(text):
    return re.findall(r"'((?:[^']|'')*)'", text)

def array_after(section,marker):
    m=re.search(re.escape(marker)+r".*?array\[([^\]]*)\]",section,re.S)
    if not m: raise AssertionError("SQL array not found after "+marker)
    return vals(m.group(1))

class Phase7SQLContract(unittest.TestCase):
    def test_private_operator_tables_have_rls_without_api_policies(self):
        tables=("operator_secrets","operator_settings","operator_contributions","operator_rate_events","operator_consents","operator_review_events")
        for table in tables:
            self.assertRegex(PRIVATE_RLS_SQL,rf"(?im)^alter table private\.{table} enable row level security;\s*$")
        self.assertNotRegex(PRIVATE_RLS_SQL,r"(?i)create\s+policy|force\s+row\s+level\s+security")

    def test_client_payload_schema_version_matches(self):
        m=re.search(r"p_payload\s*->>\s*'schema_version'\s*<>\s*'([^']+)'",SQL)
        self.assertIsNotNone(m)
        self.assertEqual(int(m.group(1)),SH.SCHEMA_VERSION)
        self.assertEqual(SH.SCHEMA_VERSION,1)
        self.assertEqual(P.SCHEMA_VERSION,2)

    def test_ttp_and_country_vocabulary_matches(self):
        valid=SQL.split("create or replace function private.operator_valid_tag",1)[1].split("$$;",1)[0]
        expected=SH.sql_vocabulary()
        for prefix,key in (("a","ttp_auth"),("u","ttp_url"),("d","ttp_domain")):
            got=array_after(valid,f"p_tag like '{prefix}:%' and substr(p_tag, 3) = any (")
            self.assertEqual(set(got),set(expected[key]),prefix)
        self.assertEqual(set(array_after(valid,"substr(p_tag, 9) = any (")),set(expected["countries"]))

    def test_regex_origins_and_bounds_match_python(self):
        valid=SQL.split("create or replace function private.operator_valid_tag",1)[1].split("$$;",1)[0]
        expected=SH.sql_vocabulary()
        for family,rx in P._VOCAB.items():
            m=re.search(rf"when p_family = '{family}' then p_tag ~ '([^']+)'",valid)
            self.assertIsNotNone(m,family)
            self.assertEqual(m.group(1),rx.pattern,family)
        origin=re.search(r"origin',''\) not in \(([^)]*)\)",SQL)
        self.assertIsNotNone(origin)
        self.assertEqual(set(vals(origin.group(1))),set(P.PROVENANCE_WEIGHT))
        self.assertIn(f"jsonb_array_length(v_e -> 'tags') not between 1 and {expected['max_tags']}",SQL)
        self.assertIn(f"v_total < {expected['min_families']}",SQL)
        self.assertIn(f"v_specific < {expected['min_families']}",SQL)

    def test_generic_sets_and_prefixes_match_python(self):
        generic=SQL.split("create or replace function private.operator_is_generic",1)[1].split("$$;",1)[0]
        expected=SH.sql_vocabulary()
        ttp=generic.split("when 'ttp' then",1)[1].split("when 'linguistic' then",1)[0]
        arrays=re.findall(r"array\[([^\]]*)\]",ttp)
        self.assertEqual(len(arrays),2)
        self.assertEqual(set(vals(arrays[0])),set(expected["generic_ttp_url"]))
        self.assertEqual(set(vals(arrays[1])),set(expected["generic_ttp_domain"]))
        for family,prefixes in P._GENERIC_PREFIXES.items():
            if family=="temporal":
                self.assertRegex(generic,r"when 'temporal' then true")
                continue
            m=re.search(rf"when '{family}' then p_tag ~ '([^']+)'",generic)
            self.assertIsNotNone(m,family)
            wanted="^("+"|".join(prefixes)+")" if len(prefixes)>1 else "^"+prefixes[0]
            self.assertEqual(m.group(1),wanted,family)

if __name__=="__main__": unittest.main()
