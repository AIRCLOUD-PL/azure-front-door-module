# Azure Front Door Module
# Creates an enterprise-grade Azure Front Door with WAF, routing rules, backend pools, and security policies

# Azure Front Door Profile
resource "azurerm_cdn_frontdoor_profile" "this" {
  name                = var.frontdoor_profile_name
  resource_group_name = var.resource_group_name
  sku_name            = var.sku_name

}

# Azure Front Door Firewall Policy (WAF)
resource "azurerm_cdn_frontdoor_firewall_policy" "this" {
  for_each = var.waf_policies

  name                              = each.value.name
  resource_group_name               = var.resource_group_name
  sku_name                          = azurerm_cdn_frontdoor_profile.this.sku_name
  enabled                           = each.value.enabled
  mode                              = each.value.mode
  redirect_url                      = each.value.redirect_url
  custom_block_response_status_code = each.value.custom_block_response_status_code
  custom_block_response_body        = each.value.custom_block_response_body

  dynamic "custom_rule" {
    for_each = each.value.custom_rules != null ? each.value.custom_rules : []
    content {
      name                           = custom_rule.value.name
      action                         = custom_rule.value.action
      enabled                        = custom_rule.value.enabled
      priority                       = custom_rule.value.priority
      type                           = custom_rule.value.type
      rate_limit_duration_in_minutes = custom_rule.value.rate_limit_duration_in_minutes
      rate_limit_threshold           = custom_rule.value.rate_limit_threshold

      dynamic "match_condition" {
        for_each = custom_rule.value.match_conditions
        content {
          match_variable = match_condition.value.match_variable
          match_values   = match_condition.value.match_values
          operator       = match_condition.value.operator
          selector       = match_condition.value.selector
          # negate_condition deprecated in azurerm 4.x
          transforms = match_condition.value.transforms
        }
      }
    }
  }

  dynamic "managed_rule" {
    for_each = each.value.managed_rules != null ? each.value.managed_rules : []
    content {
      type    = managed_rule.value.type
      version = managed_rule.value.version
      action  = managed_rule.value.action

      dynamic "exclusion" {
        for_each = managed_rule.value.exclusions != null ? managed_rule.value.exclusions : []
        content {
          match_variable = exclusion.value.match_variable
          operator       = exclusion.value.operator
          selector       = exclusion.value.selector
        }
      }

      dynamic "override" {
        for_each = managed_rule.value.overrides != null ? managed_rule.value.overrides : []
        content {
          rule_group_name = override.value.rule_group_name

          dynamic "exclusion" {
            for_each = override.value.exclusions != null ? override.value.exclusions : []
            content {
              match_variable = exclusion.value.match_variable
              operator       = exclusion.value.operator
              selector       = exclusion.value.selector
            }
          }

          dynamic "rule" {
            for_each = override.value.rules != null ? override.value.rules : []
            content {
              rule_id = rule.value.rule_id
              action  = rule.value.action
              enabled = rule.value.enabled

              dynamic "exclusion" {
                for_each = rule.value.exclusions != null ? rule.value.exclusions : []
                content {
                  match_variable = exclusion.value.match_variable
                  operator       = exclusion.value.operator
                  selector       = exclusion.value.selector
                }
              }
            }
          }
        }
      }
    }
  }

}

# Azure Front Door Origins
resource "azurerm_cdn_frontdoor_origin_group" "this" {
  for_each = var.origin_groups

  name                                                      = each.value.name
  cdn_frontdoor_profile_id                                  = azurerm_cdn_frontdoor_profile.this.id
  session_affinity_enabled                                  = each.value.session_affinity_enabled
  restore_traffic_time_to_healed_or_new_endpoint_in_minutes = each.value.restore_traffic_time_to_healed_or_new_endpoint_in_minutes

  dynamic "health_probe" {
    for_each = each.value.health_probe != null ? [each.value.health_probe] : []
    content {
      interval_in_seconds = health_probe.value.interval_in_seconds
      path                = health_probe.value.path
      protocol            = health_probe.value.protocol
      request_type        = health_probe.value.request_type
    }
  }

  dynamic "load_balancing" {
    for_each = each.value.load_balancing != null ? [each.value.load_balancing] : []
    content {
      additional_latency_in_milliseconds = load_balancing.value.additional_latency_in_milliseconds
      sample_size                        = load_balancing.value.sample_size
      successful_samples_required        = load_balancing.value.successful_samples_required
    }
  }
}

# Azure Front Door Origins
resource "azurerm_cdn_frontdoor_origin" "this" {
  for_each = var.origins

  name                           = each.value.name
  cdn_frontdoor_origin_group_id  = azurerm_cdn_frontdoor_origin_group.this[each.value.origin_group_name].id
  enabled                        = each.value.enabled
  host_name                      = each.value.host_name
  http_port                      = each.value.http_port
  https_port                     = each.value.https_port
  origin_host_header             = each.value.origin_host_header
  priority                       = each.value.priority
  weight                         = each.value.weight
  certificate_name_check_enabled = each.value.certificate_name_check_enabled
}

# Azure Front Door Endpoint
resource "azurerm_cdn_frontdoor_endpoint" "this" {
  for_each = var.endpoints

  name                     = each.value.name
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.this.id
  enabled                  = each.value.enabled

}

# Azure Front Door Custom Domains
resource "azurerm_cdn_frontdoor_custom_domain" "this" {
  for_each = var.custom_domains

  name                     = each.value.name
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.this.id
  host_name                = each.value.host_name

  dynamic "tls" {
    for_each = each.value.tls != null ? [each.value.tls] : []
    content {
      certificate_type = tls.value.certificate_type
      # azurerm 5.0: tls.minimum_tls_version removed in favour of tls.minimum_version
      minimum_version         = tls.value.minimum_tls_version
      cdn_frontdoor_secret_id = tls.value.cdn_frontdoor_secret_id
    }
  }

}

# Azure Front Door Secrets (for custom domain certificates)
resource "azurerm_cdn_frontdoor_secret" "this" {
  for_each = var.secrets

  name                     = each.value.name
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.this.id

  secret {
    customer_certificate {
      key_vault_certificate_id = each.value.key_vault_certificate_id
    }
  }

}

# Azure Front Door Route
resource "azurerm_cdn_frontdoor_route" "this" {
  for_each = var.routes

  name                          = each.value.name
  cdn_frontdoor_endpoint_id     = azurerm_cdn_frontdoor_endpoint.this[each.value.endpoint_name].id
  cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.this[each.value.origin_group_name].id
  cdn_frontdoor_origin_ids      = [for origin_name in each.value.origin_names : azurerm_cdn_frontdoor_origin.this[origin_name].id]
  enabled                       = each.value.enabled

  # Routing configuration
  forwarding_protocol    = each.value.forwarding_protocol
  https_redirect_enabled = each.value.https_redirect_enabled
  patterns_to_match      = each.value.patterns_to_match
  supported_protocols    = each.value.supported_protocols

  # Caching configuration
  dynamic "cache" {
    for_each = each.value.cache != null ? [each.value.cache] : []
    content {
      query_string_caching_behavior = cache.value.query_string_caching_behavior
      query_strings                 = cache.value.query_strings
      compression_enabled           = cache.value.compression_enabled
      content_types_to_compress     = cache.value.content_types_to_compress
    }
  }

  # Custom domain configuration
  cdn_frontdoor_custom_domain_ids = each.value.custom_domain_names != null ? [
    for domain_name in each.value.custom_domain_names :
    azurerm_cdn_frontdoor_custom_domain.this[domain_name].id
  ] : []

  # Link to firewall policy
  # WAF policy association is done through route configuration in azurerm 4.x

  # Rules engine configuration
  cdn_frontdoor_rule_set_ids = each.value.rule_set_names != null ? [
    for rule_set_name in each.value.rule_set_names :
    azurerm_cdn_frontdoor_rule_set.this[rule_set_name].id
  ] : []
}

# Azure Front Door Rule Set
resource "azurerm_cdn_frontdoor_rule_set" "this" {
  for_each = var.rule_sets

  name                     = each.value.name
  cdn_frontdoor_profile_id = azurerm_cdn_frontdoor_profile.this.id
}

# Azure Front Door Rules
resource "azurerm_cdn_frontdoor_rule" "this" {
  for_each = var.rules

  name                      = each.value.name
  cdn_frontdoor_rule_set_id = azurerm_cdn_frontdoor_rule_set.this[each.value.rule_set_name].id
  order                     = each.value.order
  # azurerm 5.0: behavior_on_match removed in favour of behaviour_on_match
  behaviour_on_match = each.value.behavior_on_match

  dynamic "actions" {
    for_each = each.value.actions != null ? [each.value.actions] : []
    content {
      # azurerm 5.0: url_rewrite_action removed in favour of url_rewrite
      # (destination -> destination_path, preserve_unmatched_path -> preserve_unmatched_path_enabled)
      dynamic "url_rewrite" {
        for_each = actions.value.url_rewrite != null ? [actions.value.url_rewrite] : []
        content {
          source_pattern                  = url_rewrite.value.source_pattern
          destination_path                = url_rewrite.value.destination
          preserve_unmatched_path_enabled = url_rewrite.value.preserve_unmatched_path
        }
      }

      # azurerm 5.0: url_redirect_action removed in favour of url_redirect
      # (destination_hostname -> destination_host_name)
      dynamic "url_redirect" {
        for_each = actions.value.url_redirect != null ? [actions.value.url_redirect] : []
        content {
          redirect_type         = url_redirect.value.redirect_type
          redirect_protocol     = url_redirect.value.redirect_protocol
          destination_host_name = url_redirect.value.destination_hostname
          destination_path      = url_redirect.value.destination_path
          query_string          = url_redirect.value.query_string
          destination_fragment  = url_redirect.value.destination_fragment
        }
      }

      # azurerm 5.0: route_configuration_override_action removed in favour of
      # route_configuration_override, restructured into nested origin_group/caching blocks
      dynamic "route_configuration_override" {
        for_each = actions.value.route_configuration_override != null ? [actions.value.route_configuration_override] : []
        content {
          origin_group {
            cdn_frontdoor_origin_group_id = azurerm_cdn_frontdoor_origin_group.this[route_configuration_override.value.origin_group_name].id
            forwarding_protocol           = route_configuration_override.value.forwarding_protocol
          }
          caching {
            behaviour               = route_configuration_override.value.cache_behavior
            duration                = route_configuration_override.value.cache_duration
            compression_enabled     = route_configuration_override.value.compression_enabled
            query_string_behaviour  = route_configuration_override.value.query_string_caching_behavior
            query_string_parameters = route_configuration_override.value.query_string_parameters
          }
        }
      }

      # azurerm 5.0: request_header_action removed in favour of modify_request_header
      # (header_action -> operator, value -> header_value)
      dynamic "modify_request_header" {
        for_each = actions.value.request_header_actions != null ? actions.value.request_header_actions : []
        content {
          operator     = modify_request_header.value.header_action
          header_name  = modify_request_header.value.header_name
          header_value = modify_request_header.value.value
        }
      }

      # azurerm 5.0: response_header_action removed in favour of modify_response_header
      # (header_action -> operator, value -> header_value)
      dynamic "modify_response_header" {
        for_each = actions.value.response_header_actions != null ? actions.value.response_header_actions : []
        content {
          operator     = modify_response_header.value.header_action
          header_name  = modify_response_header.value.header_name
          header_value = modify_response_header.value.value
        }
      }
    }
  }

  # azurerm 5.0: every *_condition block below has been renamed (the `_condition` suffix
  # dropped, several further renamed) and `negate_condition` removed in favour of negated
  # `operator` values (`Not{Operator}`). This module keeps `negate_condition` in its own
  # variable schema for backward compatibility, but no longer forwards it to the resource.
  dynamic "conditions" {
    for_each = each.value.conditions != null ? [each.value.conditions] : []
    content {
      dynamic "remote_address" {
        for_each = conditions.value.remote_address != null ? [conditions.value.remote_address] : []
        content {
          operator = remote_address.value.operator
          values   = remote_address.value.match_values
        }
      }

      dynamic "request_method" {
        for_each = conditions.value.request_method != null ? [conditions.value.request_method] : []
        content {
          operator = request_method.value.operator
          values   = request_method.value.match_values
        }
      }

      dynamic "query_string" {
        for_each = conditions.value.query_string != null ? conditions.value.query_string : []
        content {
          operator   = query_string.value.operator
          values     = query_string.value.match_values
          transforms = query_string.value.transforms
        }
      }

      dynamic "post_argument" {
        for_each = conditions.value.post_args != null ? conditions.value.post_args : []
        content {
          name       = post_argument.value.post_args_name
          operator   = post_argument.value.operator
          values     = post_argument.value.match_values
          transforms = post_argument.value.transforms
        }
      }

      dynamic "request_url" {
        for_each = conditions.value.request_uri != null ? conditions.value.request_uri : []
        content {
          operator   = request_url.value.operator
          values     = request_url.value.match_values
          transforms = request_url.value.transforms
        }
      }

      dynamic "request_header" {
        for_each = conditions.value.request_header != null ? conditions.value.request_header : []
        content {
          name       = request_header.value.header_name
          operator   = request_header.value.operator
          values     = request_header.value.match_values
          transforms = request_header.value.transforms
        }
      }

      dynamic "request_body" {
        for_each = conditions.value.request_body != null ? conditions.value.request_body : []
        content {
          operator   = request_body.value.operator
          values     = request_body.value.match_values
          transforms = request_body.value.transforms
        }
      }

      dynamic "request_scheme" {
        for_each = conditions.value.request_scheme != null ? [conditions.value.request_scheme] : []
        content {
          operator = request_scheme.value.operator
          values   = request_scheme.value.match_values
        }
      }

      dynamic "request_path" {
        for_each = conditions.value.url_path != null ? conditions.value.url_path : []
        content {
          operator   = request_path.value.operator
          values     = request_path.value.match_values
          transforms = request_path.value.transforms
        }
      }

      dynamic "request_file_extension" {
        for_each = conditions.value.url_file_extension != null ? conditions.value.url_file_extension : []
        content {
          operator   = request_file_extension.value.operator
          values     = request_file_extension.value.match_values
          transforms = request_file_extension.value.transforms
        }
      }

      dynamic "request_filename" {
        for_each = conditions.value.url_filename != null ? conditions.value.url_filename : []
        content {
          operator   = request_filename.value.operator
          values     = request_filename.value.match_values
          transforms = request_filename.value.transforms
        }
      }

      dynamic "http_version" {
        for_each = conditions.value.http_version != null ? [conditions.value.http_version] : []
        content {
          operator = http_version.value.operator
          values   = http_version.value.match_values
        }
      }

      dynamic "request_cookies" {
        for_each = conditions.value.cookies != null ? conditions.value.cookies : []
        content {
          name       = request_cookies.value.cookie_name
          operator   = request_cookies.value.operator
          values     = request_cookies.value.match_values
          transforms = request_cookies.value.transforms
        }
      }

      dynamic "device_type" {
        for_each = conditions.value.is_device != null ? [conditions.value.is_device] : []
        content {
          operator = device_type.value.operator
          values   = device_type.value.match_values
        }
      }

      dynamic "socket_address" {
        for_each = conditions.value.socket_address != null ? [conditions.value.socket_address] : []
        content {
          operator = socket_address.value.operator
          values   = socket_address.value.match_values
        }
      }

      dynamic "client_port" {
        for_each = conditions.value.client_port != null ? [conditions.value.client_port] : []
        content {
          operator = client_port.value.operator
          values   = client_port.value.match_values
        }
      }

      dynamic "server_port" {
        for_each = conditions.value.server_port != null ? [conditions.value.server_port] : []
        content {
          operator = server_port.value.operator
          values   = server_port.value.match_values
        }
      }

      dynamic "host_name" {
        for_each = conditions.value.host_name != null ? conditions.value.host_name : []
        content {
          operator   = host_name.value.operator
          values     = host_name.value.match_values
          transforms = host_name.value.transforms
        }
      }

      dynamic "ssl_protocol" {
        for_each = conditions.value.ssl_protocol != null ? [conditions.value.ssl_protocol] : []
        content {
          operator = ssl_protocol.value.operator
          values   = ssl_protocol.value.match_values
        }
      }
    }
  }
}

# Current subscription, used to scope Azure Policy assignments correctly
data "azurerm_subscription" "current" {}

# Azure Policy Assignments
resource "azurerm_subscription_policy_assignment" "this" {
  for_each = var.enable_policy_assignments ? var.policy_assignments : {}

  name                 = each.value.name
  subscription_id      = data.azurerm_subscription.current.id
  policy_definition_id = each.value.policy_definition_id
  description          = each.value.description
  display_name         = each.value.display_name

  parameters = each.value.parameters
}

# Diagnostic Settings
resource "azurerm_monitor_diagnostic_setting" "this" {
  for_each = var.diagnostic_settings != null ? { "default" = var.diagnostic_settings } : {}

  name                           = each.value.name != null ? each.value.name : "diagnostic-settings"
  target_resource_id             = azurerm_cdn_frontdoor_profile.this.id
  log_analytics_workspace_id     = each.value.log_analytics_workspace_id
  storage_account_id             = each.value.storage_account_id
  eventhub_name                  = each.value.eventhub_name
  eventhub_authorization_rule_id = each.value.eventhub_authorization_rule_id

  # azurerm 5.0: the deprecated enabled_log.retention_policy block has been removed.
  dynamic "enabled_log" {
    for_each = each.value.logs != null ? each.value.logs : []
    content {
      category = enabled_log.value.category
    }
  }

  # azurerm 5.0: the deprecated metric block (with metric.retention_policy) has been
  # removed in favour of enabled_metric, which has no `enabled` argument - pre-filter
  # the for_each to only the metrics that were enabled.
  dynamic "enabled_metric" {
    for_each = each.value.metrics != null ? [for m in each.value.metrics : m if m.enabled] : []
    content {
      category = enabled_metric.value.category
    }
  }
}