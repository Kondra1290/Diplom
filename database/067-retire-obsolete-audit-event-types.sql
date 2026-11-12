BEGIN;

-- These events belonged to the retired Enrollment Station lifecycle or to the
-- removed token-unbind audit outcome. Preserve referenced rows so that the
-- append-only audit history remains valid, but remove unused catalog entries.
DELETE FROM audit_event_types AS event_type
 WHERE event_type.code IN (
   'TOKEN_ENROLLMENT_STATION_REGISTERED',
   'TOKEN_ENROLLMENT_STATION_DISABLED',
   'TOKEN_ENROLLMENT_STATION_AUTHORIZED',
   'ENROLLMENT_STATION_REQUESTED',
   'ENROLLMENT_STATION_APPROVED',
   'ENROLLMENT_STATION_REJECTED',
   'ENROLLMENT_STATION_BOOTSTRAP_ISSUED',
   'ENROLLMENT_STATION_CSR_ACCEPTED',
   'ENROLLMENT_STATION_ACTIVATED',
   'ENROLLMENT_STATION_ONBOARDING_CANCELLED',
   'ENROLLMENT_STATION_ONBOARDING_FAILED',
   'HARDWARE_TOKEN_UNBOUND'
 )
   AND NOT EXISTS (
     SELECT 1
       FROM audit_logs AS audit_log
      WHERE audit_log.event_type_id = event_type.id
   );

COMMIT;
