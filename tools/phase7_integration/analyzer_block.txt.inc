    # Phase 7: behavioural common-operator detection over this visitor's own retained scans. Reads the register/Phase 2 data
    # built above, persists only a minimal profile to the visitor's own database, makes no network call, never touches score/verdict.
    try:
        result["operator_detection"] = operator_detection.detect(result)
    except Exception:
        result["operator_detection"] = None
