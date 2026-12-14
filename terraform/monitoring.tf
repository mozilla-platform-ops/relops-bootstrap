# Backups for the CA, long-lived audit logs, and alerts for the vault delivery path.
#
# Why each piece exists (RRA, 2026-12):
#   - The step-ca-state disk holds the root + intermediate keys and ca.json. Until now it had
#     no snapshots, so a corrupted disk or a bad operator command meant a new CA, a new LB
#     Trust Config, new SimpleMDM SCEP profiles and re-enrolling every host. The tart pools
#     fetch their vault on every VM launch, so the CA and broker are runtime dependencies.
#   - Broker events only lived in the _Default bucket (30 days).
#   - Nothing alerted on the broker's own denial events or on changes to what it serves.

# --- CA disk snapshots -------------------------------------------------------------------

# Snapshots contain the CA key material (encrypted with the CA password, which is on the
# same disk). Treat read access to snapshots exactly like access to the disk itself: the
# same project IAM governs both.
resource "google_compute_resource_policy" "step_ca_state_snapshots" {
  name   = "step-ca-state-daily"
  region = var.region

  snapshot_schedule_policy {
    schedule {
      daily_schedule {
        days_in_cycle = 1
        start_time    = "08:00" # UTC; quiet hours for MDC1 enrollment
      }
    }
    retention_policy {
      max_retention_days    = var.step_ca_snapshot_retention_days
      on_source_disk_delete = "KEEP_AUTO_SNAPSHOTS"
    }
    snapshot_properties {
      storage_locations = [var.region]
      labels = {
        purpose = "step-ca-state-backup"
      }
    }
  }
}

resource "google_compute_disk_resource_policy_attachment" "step_ca_state_snapshots" {
  name = google_compute_resource_policy.step_ca_state_snapshots.name
  disk = google_compute_disk.step_ca_state.name
  zone = var.zone
}

# --- Long-retention audit bucket -----------------------------------------------------------

# A copy of the broker's own events plus Secret Manager / Cloud Run / CA-VM admin activity,
# kept longer than the _Default bucket's 30 days. The _Default bucket still receives them too.
resource "google_logging_project_bucket_config" "vault_audit" {
  project        = var.project_id
  location       = "global"
  bucket_id      = "vault-delivery-audit"
  retention_days = var.vault_audit_retention_days
  description    = "vault-broker events and admin activity on the vault delivery path"
}

locals {
  broker_log = "resource.type=\"cloud_run_revision\" AND resource.labels.service_name=\"vault-broker\""

  # Roles whose fetches are rare and should line up with a reprovision. The tart pools fetch
  # on every VM launch (hundreds a day), so they are left out of the per-fetch alert.
  vault_quiet_roles = [
    for r in var.puppet_roles : r if !can(regex("_m_vms(_staging)?$", r))
  ]
}

resource "google_logging_project_sink" "vault_audit" {
  name        = "vault-delivery-audit"
  destination = "logging.googleapis.com/${google_logging_project_bucket_config.vault_audit.id}"
  filter      = <<-EOT
    (${local.broker_log} AND jsonPayload.event:*)
    OR protoPayload.serviceName="secretmanager.googleapis.com"
    OR (protoPayload.serviceName="run.googleapis.com" AND resource.labels.service_name="vault-broker")
    OR (resource.type="gce_instance" AND protoPayload.resourceName:"instances/step-ca")
    OR resource.type="gce_disk"
  EOT

  # Same-project log bucket: no writer-identity grant is needed.
  unique_writer_identity = true
}

# --- Alerts --------------------------------------------------------------------------------
#
# Log-match alerts: each fires on a single matching entry, rate-limited per policy. They
# go to var.alert_notification_channels; with none set, incidents still open in Cloud
# Monitoring but nobody is notified.

locals {
  vault_alerts = {
    broker-role-mismatch = {
      name   = "vault-broker: cert presented for a different role"
      filter = "${local.broker_log} AND jsonPayload.event=\"auth.role_mismatch\""
      doc    = "A valid step-ca cert asked /secret/ for a role other than the one in its SPIFFE ID. No secret was served. Nothing legitimate does this: check the hostname and cert serial in the entry."
    }
    broker-auth-failed = {
      name   = "vault-broker: request without a valid client cert"
      filter = "${local.broker_log} AND jsonPayload.event=\"auth.failed\""
      doc    = "A request from the MDC1 egress reached /secret/ without a cert that chains to the RelOps CA, or with an unparseable leaf. Zero of these in the 30 days before this alert was added."
    }
    broker-rate-limited = {
      name   = "vault-broker: client cert rate-limited"
      filter = "${local.broker_log} AND jsonPayload.event=\"auth.rate_limited\""
      doc    = "One cert serial exceeded the per-instance rate limit. A fetch loop or someone scraping with a stolen cert."
    }
    broker-read-failed = {
      name   = "vault-broker: Secret Manager read failed"
      filter = "${local.broker_log} AND jsonPayload.event=\"secret.read_failed\""
      doc    = "The broker could not read a vault-<role> secret (empty container, IAM change or outage). Tart VMs launched now start without a vault."
    }
    vault-fetch-bare-metal = {
      name   = "vault-broker: vault served to a bare-metal role"
      filter = "${local.broker_log} AND jsonPayload.event=\"secret.served\" AND jsonPayload.role=(${join(" OR ", [for r in local.vault_quiet_roles : "\"${r}\""])})"
      doc    = "Expected only while a host is being reprovisioned. Confirm a matching job in Hangar's reprovision ledger for the hostname in the entry; a fetch with no job, or with a host name that isn't a fleet host, needs investigating."
    }
    vault-secret-changed = {
      name   = "Secret Manager: vault or CA secret changed"
      filter = "protoPayload.serviceName=\"secretmanager.googleapis.com\" AND protoPayload.methodName=~\"(AddSecretVersion|DisableSecretVersion|EnableSecretVersion|DestroySecretVersion|SetIamPolicy|CreateSecret|DeleteSecret|UpdateSecret)$\""
      doc    = "Someone changed a secret or its IAM in relops-bootstrap. A new vault-<role> version is served to every host that fetches next. Confirm the change was planned."
    }
    broker-deployed = {
      name   = "vault-broker: service changed"
      filter = "protoPayload.serviceName=\"run.googleapis.com\" AND resource.labels.service_name=\"vault-broker\" AND protoPayload.methodName=~\"(ReplaceService|UpdateService|CreateService|DeleteService|SetIamPolicy)$\""
      doc    = "A new revision, config change or IAM change on vault-broker. This service can read every vault-<role> secret; confirm the deploy was planned and the image is the expected one."
    }
  }
}

resource "google_monitoring_alert_policy" "vault" {
  for_each = local.vault_alerts

  display_name = each.value.name
  combiner     = "OR"
  severity     = "WARNING"

  conditions {
    display_name = each.value.name
    condition_matched_log {
      filter = each.value.filter
    }
  }

  alert_strategy {
    notification_rate_limit {
      period = "300s"
    }
    auto_close = "86400s"
  }

  documentation {
    content   = each.value.doc
    mime_type = "text/markdown"
  }

  notification_channels = var.alert_notification_channels

  depends_on = [google_project_service.apis]
}
