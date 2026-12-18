from urllib.parse import unquote_plus


def analyze_request(path, status):

    path = unquote_plus(unquote_plus(path)).lower()

    rules = {
        "Sensitive File Probe": [
            "/.git/",
            "/.git",
            "/.aws/",
            "/.svn/",
            "/.env",
            "/backup.zip",
            "/config.php"
        ],

        "Admin Panel Probe": [
            "/wp-login.php",
            "/wp-admin",
            "/phpmyadmin"
        ],

        "Potential Path Traversal": [
            "../",
            "..\\"
        ],

        "Potential SQL Injection": [
            "union select",
            "union all select",
            "' or 1=1",
            "sleep("
        ],

        "Potential XSS": [
            "<script",
            "javascript:",
            "onerror="
        ]
    }

    for event_type, patterns in rules.items():

        if any(pattern in path for pattern in patterns):

            severity = "Medium"

            if 200 <= status < 300:
                severity = "High"

            return {
                "event_type": event_type,
                "severity": severity,
                "suspicious": True
            }

    if status >= 500:

        return {
            "event_type": "Server Error",
            "severity": "Medium",
            "suspicious": False
        }

    if status == 404:

        return {
            "event_type": "Resource Not Found",
            "severity": "Low",
            "suspicious": False
        }

    if status == 403:

        return {
            "event_type": "Access Forbidden",
            "severity": "Low",
            "suspicious": False
        }

    return {
        "event_type": "Normal Request",
        "severity": "Low",
        "suspicious": False
    }


if __name__ == "__main__":

    tests = [
        ("/portfolio/", 200),
        ("/.git/HEAD", 404),
        ("/.env", 200),
        ("/wp-login.php", 404),
        ("/api/test", 500)
    ]

    for path, status in tests:

        result = analyze_request(path, status)

        print(path, status, result)
