import type {
  LdapUserAdministrationSummary,
  ResourceAdministrationSummary,
} from "./app-model";

export function getUserAccessLabels(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string[] {
  const resourcesByCode = new Map(
    resources.map((resource) => [resource.code, resource]),
  );

  return user.resourceAccesses.map((assignment) => {
    const resource = resourcesByCode.get(assignment.resourceCode);
    const name = resource?.name ?? assignment.resourceCode;
    const credential = resource?.credentialReferences.find(
      (reference) => reference.id === assignment.credentialReferenceId,
    );

    if (assignment.resourceCode === "postgres-demo") {
      const username = user.username.trim().toLowerCase();
      const ownerUsername = credential?.ownerUsername?.trim().toLowerCase();

      if (!credential || ownerUsername !== username) {
        return `${name}: персональная учётная запись не назначена`;
      }

      return `${name}: ${credential.label}`;
    }

    return credential ? `${name}: ${credential.label}` : name;
  });
}

export function describeUserAccess(
  user: LdapUserAdministrationSummary,
  resources: ResourceAdministrationSummary[],
): string {
  const labels = getUserAccessLabels(user, resources);
  if (labels.length === 0) {
    return "Нет доступа";
  }

  const visibleLabels = labels.slice(0, 2).join(", ");
  return labels.length > 2 ? `${visibleLabels}, …` : visibleLabels;
}
