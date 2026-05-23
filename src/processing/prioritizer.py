def calculate_priority(vuln):
    """
    Calculate the priority level and numerical priority score for a vulnerability.
    Priority Levels: CRITICAL, HIGH, MEDIUM, LOW
    
    Rules:
    1. If KEV Status is True, it is elevated to CRITICAL immediately (highest risk).
    2. If CVSS Score >= 9.0, it is CRITICAL.
    3. If CVSS Score is between 7.0 and 8.9, or exploit_status is True, it is HIGH.
    4. If CVSS Score is between 4.0 and 6.9, it is MEDIUM.
    5. If CVSS Score is below 4.0, it is LOW.
    """
    cvss = vuln.get("cvss_score")
    is_kev = vuln.get("kev_status", False)
    is_exploited = vuln.get("exploit_status", False)
    
    # Standardize KEV/Exploited boolean conversions
    is_kev = bool(is_kev)
    is_exploited = bool(is_exploited)
    
    # Determine Priority Level
    if is_kev or (cvss is not None and cvss >= 9.0):
        level = "CRITICAL"
    elif (cvss is not None and cvss >= 7.0) or is_exploited:
        level = "HIGH"
    elif cvss is not None and cvss >= 4.0:
        level = "MEDIUM"
    else:
        level = "LOW"
        
    # Calculate a composite priority score (0.0 to 10.0)
    # Starts with CVSS base score (defaults to 5.0 if None)
    base_score = cvss if cvss is not None else 5.0
    
    # Boost score if KEV or exploits exist
    boost = 0.0
    if is_kev:
        boost += 2.5
    elif is_exploited:
        boost += 1.5
        
    score = min(base_score + boost, 10.0)
    
    # If KEV is true, guarantee it is treated as a critical score
    if is_kev:
        score = max(score, 9.5)
        
    return level, round(score, 1)
