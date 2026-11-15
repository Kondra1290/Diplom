const sensitiveQueryParameterNames = new Set([
  'token',
  'sessiontoken',
  'presencetoken',
  'grant',
  'csrftoken',
]);

export function stripSensitiveQueryParameters(requestUrl, baseUrl) {
  const url = new URL(requestUrl, baseUrl);
  let changed = false;

  for (const name of [...url.searchParams.keys()]) {
    if (!sensitiveQueryParameterNames.has(name.toLowerCase())) continue;
    url.searchParams.delete(name);
    changed = true;
  }

  return changed ? `${url.pathname}${url.search}` : undefined;
}
