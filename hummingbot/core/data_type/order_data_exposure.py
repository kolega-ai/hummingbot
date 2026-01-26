"""
Order Data Exposure Control Module

This module provides security controls for sensitive trading data exposure
in InFlightOrder serialization. It implements tiered exposure levels to
prevent information disclosure while maintaining operational functionality.

Security Levels:
- MINIMAL: Only non-sensitive identifiers and status
- MONITORING: Safe data for remote monitoring (masked sensitive values)
- OPERATIONAL: Full data needed for trading operations  
- FULL: Complete data (backward compatibility default)
"""

import math
from enum import Enum
from typing import Set, Dict, Any, Optional


class OrderDataExposureLevel(Enum):
    """Defines data exposure levels for order information."""
    MINIMAL = "minimal"          # Only non-sensitive identifiers and status
    MONITORING = "monitoring"    # Safe data for remote monitoring (masked values)
    OPERATIONAL = "operational"  # Full data needed for trading operations
    FULL = "full"               # Complete data (current default behavior)


class OrderDataExposureConfig:
    """Configuration for order data exposure control."""
    
    # Fields allowed at each exposure level (cumulative)
    FIELD_VISIBILITY = {
        OrderDataExposureLevel.MINIMAL: {
            "client_order_id",      # Internal identifier (hashed for logs)
            "trading_pair",         # Market pair (generally public info)
            "order_type",          # LIMIT/MARKET (non-sensitive)
            "trade_type",          # BUY/SELL (directional info only)
            "last_state",          # Order state enum value
            "creation_timestamp",   # When created
        },
        OrderDataExposureLevel.MONITORING: {
            "exchange_order_id",    # For correlation (will be hashed)
            "price",               # Will be masked to show magnitude
            "amount",              # Will be masked to show magnitude
            "executed_amount_base", # Will be masked to show magnitude
            "executed_amount_quote",# Will be masked to show magnitude
            "leverage",            # Position parameters
            "position",            # Position direction
            "last_update_timestamp", # Update timing
        },
        OrderDataExposureLevel.OPERATIONAL: {
            "order_fills",         # Execution details (may be masked)
            "cumulative_fee_paid_base",   # Fee information
            "cumulative_fee_paid_quote",  # Fee information
        },
        OrderDataExposureLevel.FULL: {
            # No restrictions - includes all available data
        }
    }
    
    # Fields that should be masked at MONITORING level
    MASKED_FIELDS = {
        "price", "amount", "executed_amount_base", 
        "executed_amount_quote", "cumulative_fee_paid_base",
        "cumulative_fee_paid_quote"
    }
    
    # Fields that should be hashed instead of masked
    HASHED_FIELDS = {
        "client_order_id", "exchange_order_id"
    }
    
    @classmethod
    def get_allowed_fields(cls, level: OrderDataExposureLevel) -> Set[str]:
        """Get all fields allowed for a given exposure level."""
        if level == OrderDataExposureLevel.FULL:
            # FULL level allows everything - no field restrictions
            return set()  # Empty set means no restrictions
            
        allowed = set()
        # Accumulate fields from MINIMAL up to requested level
        for exposure_level in [OrderDataExposureLevel.MINIMAL, 
                             OrderDataExposureLevel.MONITORING, 
                             OrderDataExposureLevel.OPERATIONAL]:
            if exposure_level in cls.FIELD_VISIBILITY:
                allowed.update(cls.FIELD_VISIBILITY[exposure_level])
            if exposure_level == level:
                break
        return allowed
    
    @classmethod
    def should_mask_field(cls, field: str, level: OrderDataExposureLevel) -> bool:
        """Check if a field should be masked at the given exposure level."""
        return level == OrderDataExposureLevel.MONITORING and field in cls.MASKED_FIELDS
    
    @classmethod
    def should_hash_field(cls, field: str, level: OrderDataExposureLevel) -> bool:
        """Check if a field should be hashed at the given exposure level."""
        return (level in [OrderDataExposureLevel.MINIMAL, OrderDataExposureLevel.MONITORING] 
                and field in cls.HASHED_FIELDS)


def mask_sensitive_value(value: Any, field_name: str = "") -> Any:
    """
    Mask sensitive values for monitoring exposure.
    
    This function obscures actual values while preserving useful magnitude
    information for monitoring and debugging purposes.
    
    Args:
        value: The value to mask
        field_name: Optional field name for context-aware masking
        
    Returns:
        Masked version of the value that preserves general magnitude
    """
    if value is None:
        return None
    
    if isinstance(value, (int, float)):
        # For numeric values, show order of magnitude
        if value == 0:
            return 0.0
            
        try:
            abs_value = abs(float(value))
            magnitude = 10 ** math.floor(math.log10(abs_value))
            
            # For prices, show first significant digit with order of magnitude
            if "price" in field_name.lower():
                normalized = abs_value / magnitude
                first_digit = int(normalized)
                exponent = int(math.log10(magnitude))
                return f"{first_digit}e{exponent:+d}"
            else:
                # For amounts, show rounded magnitude
                if magnitude >= 1:
                    return f"~{magnitude:.0e}"
                else:
                    # For small decimals, show precision level
                    precision = -int(math.log10(magnitude))
                    return f"~1e-{precision}"
        except (ValueError, OverflowError):
            return "***"
    
    if isinstance(value, str):
        # For string values, show partial information
        if not value:
            return ""
        if len(value) > 8:
            return f"{value[:3]}...{value[-3:]}"
        elif len(value) > 4:
            return f"{value[:2]}...{value[-2:]}"
        else:
            return "***"
    
    # For other types, just mask completely
    return "***"


def hash_identifier(identifier: str, prefix: str = "") -> str:
    """
    Create a consistent hash of an identifier for logging/monitoring.
    
    Args:
        identifier: The identifier to hash
        prefix: Optional prefix for the hash (e.g., "order_", "trade_")
    
    Returns:
        Hashed identifier that's consistent but not reversible
    """
    if not identifier:
        return ""
    
    # Use a simple hash for consistency (not cryptographically secure)
    import hashlib
    hash_obj = hashlib.sha256(identifier.encode('utf-8'))
    # Take first 8 characters of hash for readability
    short_hash = hash_obj.hexdigest()[:8]
    
    return f"{prefix}{short_hash}"


def apply_data_masking(value: Any, field_name: str, exposure_level: OrderDataExposureLevel) -> Any:
    """
    Apply appropriate data protection based on field and exposure level.
    
    Args:
        value: The value to protect
        field_name: Name of the field being processed
        exposure_level: Current exposure level
        
    Returns:
        Protected value (masked, hashed, or original based on policy)
    """
    config = OrderDataExposureConfig()
    
    if config.should_hash_field(field_name, exposure_level):
        if isinstance(value, str):
            return hash_identifier(value, f"{field_name[:4]}_")
        else:
            return str(value)  # Convert to string and hash
            
    if config.should_mask_field(field_name, exposure_level):
        return mask_sensitive_value(value, field_name)
    
    return value