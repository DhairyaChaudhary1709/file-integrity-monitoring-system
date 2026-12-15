"""
app/utils/helpers.py
--------------------
Small reusable helper functions used across the project.
Keeping them here avoids code duplication in routes.py and scanner.py.
"""

import os


def is_valid_filepath(filepath):
    """
    Check if a given path points to an existing, readable file.

    Args:
        filepath (str): The path to validate.

    Returns:
        bool: True if the path is a readable file, False otherwise.
    """
    return os.path.isfile(filepath) and os.access(filepath, os.R_OK)


def shorten_path(filepath, max_length=60):
    """
    Shorten a long file path for display in the UI.

    Example:
        C:/Users/student/Documents/very/long/path/to/file.txt
        becomes → ...path/to/file.txt

    Args:
        filepath   (str): Full path.
        max_length (int): Maximum characters to show (default 60).

    Returns:
        str: Shortened path string.
    """
    if len(filepath) <= max_length:
        return filepath
    return "..." + filepath[-(max_length - 3):]


def get_status_badge_color(status):
    """
    Map a file status string to a Bootstrap badge color class.

    Args:
        status (str): "OK", "MODIFIED", or "DELETED".

    Returns:
        str: A Bootstrap color keyword ("success", "danger", "warning").
    """
    mapping = {
        "OK":       "success",
        "MODIFIED": "danger",
        "DELETED":  "warning",
    }
    return mapping.get(status, "secondary")
