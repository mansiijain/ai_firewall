"""FogGuard data ingestion, contracts, downloaders, loaders, and synthetic generators."""

from fogguard.data.contracts import (
    FeatureContract,
    FeatureSpec,
    ValidationReport,
    list_contracts,
    load_contract,
)
from fogguard.data.downloaders import (
    DATASET_CATALOG,
    DownloadResult,
    download_dataset,
    verify_sha256,
)
from fogguard.data.loaders import (
    ParquetConversionResult,
    convert_csv_to_parquet,
    load_parquet_dataset,
    profile_dataset,
)
from fogguard.data.synthetic import (
    generate_golden_pcap,
    generate_synthetic_cicids2018,
    generate_synthetic_edgeiiot,
)

__all__ = [
    "DATASET_CATALOG",
    "DownloadResult",
    "FeatureContract",
    "FeatureSpec",
    "ParquetConversionResult",
    "ValidationReport",
    "convert_csv_to_parquet",
    "download_dataset",
    "generate_golden_pcap",
    "generate_synthetic_cicids2018",
    "generate_synthetic_edgeiiot",
    "list_contracts",
    "load_contract",
    "load_parquet_dataset",
    "profile_dataset",
    "verify_sha256",
]
