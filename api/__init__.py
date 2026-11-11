"""FastAPI layer for the ADS-TEK autonomous pentest agent.

Wraps the existing engine (agent.py + tools_registry/memory/scoring/reporting)
in an HTTP API. The CLI (`python agent.py ...`) continues to work unchanged; this
package only adds a non-interactive, job-based way to drive the same functions.
"""
