"""Sphinx configuration. Build with: uv run --group docs sphinx-build -W docs docs/_build"""

import os
import warnings

import paseto

# autodoc imports paseto.experimental on purpose
warnings.filterwarnings("ignore", category=paseto.PasetoExperimentalWarning)

project = "pypaseto"
author = "Ryan Littlefield"
copyright = "Ryan Littlefield and contributors"
release = version = paseto.__version__

extensions = ["myst_parser", "sphinx.ext.autodoc"]
exclude_patterns = ["_build", "design"]  # design/: local notes

myst_enable_extensions = ["colon_fence"]
myst_heading_anchors = 3

autoclass_content = "both"  # class docstring, then __init__'s
autodoc_member_order = "bysource"
autodoc_typehints_format = "short"
python_maximum_signature_line_length = 80

html_theme = "furo"
html_title = f"pypaseto {release}"
html_baseurl = os.environ.get("READTHEDOCS_CANONICAL_URL", "")
html_theme_options = {
    "source_repository": "https://github.com/rlittlefield/pypaseto/",
    "source_branch": "main",
    "source_directory": "docs/",
}
