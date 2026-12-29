"""Translate package review state into controls shared by the API and desk."""


def focus_options(package):
    """Use named evidence requests already present in the returned package."""
    workflow = package.get('workflow23') or package.get('investigation') or {}
    remediation = package.get('remediation') or package.get('approval') or {}
    items = []
    for source in (workflow.get('missing'), package.get('missing'), remediation.get('missing')):
        if isinstance(source, list):
            for entry in source:
                value = entry.get('request') if isinstance(entry, dict) else entry
                if isinstance(value, str) and value and len(value) <= 512 and value not in items:
                    items.append(value)
    return items[:12]


def review_ready(package):
    """Reviewers can approve concrete, read-only recommendations."""
    remediation = package.get('remediation') or package.get('approval') or {}
    comparison = remediation.get('comparison')
    if comparison is not None and (comparison.get('selected') != 'restore_exact'
            or (comparison.get('verification') or {}).get('formal') is not True
            or comparison['verification'].get('results', {}).get('restore_exact') != [True, False]):
        return False
    return (remediation.get('status') == 'proposed'
            and remediation.get('applied') is False
            and remediation.get('executable') is False
            and (remediation.get('verification') or {}).get('formal') is True
            and (package.get('evidence_verification') or {}).get('formal') is True)
