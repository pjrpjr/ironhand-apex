"""Wire-compatible cleanroom SaaS drop-in servers, B2B waterfall enricher, and takeover kit compiler."""

from .clay_waterfall_dropin import (
    ClayWaterfallStore,
    compute_exact_waterfall_economics,
    create_clay_server,
    enrich_domain_waterfall,
    make_clay_handler,
    normalize_public_domain,
)
from .datadog_dropin import (
    DatadogTelemetryStore,
    create_datadog_server,
    generate_datadog_migration_kit,
    make_datadog_handler,
    parse_datadog_query,
)
from .migration_kit_compiler import (
    compile_takeover_bundle,
    detect_adapter_kind,
    verify_bundle_wire_parity,
)

__all__ = [
    "ClayWaterfallStore",
    "DatadogTelemetryStore",
    "compile_takeover_bundle",
    "compute_exact_waterfall_economics",
    "create_clay_server",
    "create_datadog_server",
    "detect_adapter_kind",
    "enrich_domain_waterfall",
    "generate_datadog_migration_kit",
    "make_clay_handler",
    "make_datadog_handler",
    "normalize_public_domain",
    "parse_datadog_query",
    "verify_bundle_wire_parity",
]
