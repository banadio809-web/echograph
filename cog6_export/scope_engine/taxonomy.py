# Classification is by demonstrated impact action, not guard failure.
HIGH_THREAT={"arbitrary_file_upload","arbitrary_php_file_upload","arbitrary_file_read","arbitrary_php_file_read","arbitrary_file_deletion","arbitrary_php_file_deletion","arbitrary_options_update","rce","auth_bypass_admin","privilege_escalation_admin"}
COMMON_DANGEROUS={"stored_xss","sqli"}
WORDFENCE_OUT={"reflected_xss","dom_xss","csrf","missing_authorization","idor","shortcode_execution","dos","ssrf","open_redirect","limited_file_upload","basic_information_exposure","api_key_update","api_key_overwrite","api_key_read","private_content_disclosure","business_logic","external_service_dependent","one_time_script","html_injection","css_injection"}
PATCHSTACK_ACCEPTED={"sqli","stored_xss","reflected_xss","dom_xss","arbitrary_file_upload","arbitrary_php_file_upload","arbitrary_file_deletion","arbitrary_php_file_deletion","arbitrary_file_download","rce","shortcode_execution","php_object_injection","arbitrary_settings_change","arbitrary_options_update","privilege_escalation","privilege_escalation_admin","auth_bypass_admin","lfi","rfi","arbitrary_file_read","arbitrary_php_file_read","broken_access_control","idor","csrf","dos","sensitive_data_exposure"}
CSRF_ACCEPTED_ACTIONS=PATCHSTACK_ACCEPTED-{"csrf","reflected_xss","dom_xss","dos"}
IDOR_FAIL_OBJECTS={"order","orders","attachment","attachments","ticket","tickets","event","events","appointment","appointments"}
SIGNIFICANT_DATA={"api_key","password_hash","backup","sql_file","backup_file"}
IMPACT_TO_CLASS={"arbitrary_option_update":"arbitrary_options_update","arbitrary_options_update":"arbitrary_options_update","significant_settings_change":"arbitrary_settings_change","api_key_read":"broken_access_control","password_hash_read":"broken_access_control","backup_download":"broken_access_control","file_upload":"arbitrary_file_upload","rce":"rce","priv_esc_admin":"privilege_escalation_admin"}
def classify(guard_failure=None, impact_tags=None, sink_class=None):
    for t in (impact_tags or []):
        if t in IMPACT_TO_CLASS:
            return IMPACT_TO_CLASS[t]
    return sink_class or guard_failure or "unknown"
def actor_rank(actor):
    return {
        "unauthenticated": 0,
        "subscriber": 1,
        "customer": 1,
        "contributor": 2,
        "author": 3,
        "editor": 4,
        "admin": 5,
    }.get(actor, 99)
