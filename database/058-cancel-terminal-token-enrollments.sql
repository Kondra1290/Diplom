BEGIN;

UPDATE token_enrollment_requests AS request
   SET status = 'CANCELLED',
       completed_at = now(),
       failure_code = CASE token.status
         WHEN 'UNBOUND' THEN 'TOKEN_UNBOUND'
         WHEN 'REPLACED' THEN 'TOKEN_REPLACED'
         ELSE 'TOKEN_REVOKED'
       END,
       failure_message = CASE token.status
         WHEN 'UNBOUND' THEN 'Аппаратный токен отвязан до первого входа владельца'
         WHEN 'REPLACED' THEN 'Сертификат аппаратного токена заменён до первого входа владельца'
         ELSE 'Аппаратный токен отозван до первого входа владельца'
       END
  FROM hardware_tokens AS token
 WHERE request.token_id = token.id
   AND request.status = 'FIRST_USE_PENDING'
   AND token.status IN ('UNBOUND', 'REVOKED', 'REPLACED');

COMMIT;
