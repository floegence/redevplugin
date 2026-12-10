/** Source-derived app identity is valid only against an independently observed repository. */
export function githubAppIdentity(repositoryID: number, slug: string): { publisher_id: string; app_id: string } {
  if (!Number.isSafeInteger(repositoryID) || repositoryID <= 0) throw new Error("Repository ID must be a positive safe integer");
  if (slug.length > 80 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) throw new Error("Invalid app slug");
  const publisher_id = `github.repo.${repositoryID}`;
  return { publisher_id, app_id: `${publisher_id}.${slug}` };
}

export function validateGitHubAppIdentity(repositoryID: number, publisherID: string, appID: string): void {
  const prefix = githubAppIdentity(repositoryID, "app").publisher_id;
  if (!appID.startsWith(prefix + ".")) throw new Error("App ID does not belong to the observed GitHub repository");
  const identity = githubAppIdentity(repositoryID, appID.slice(prefix.length + 1));
  if (publisherID !== identity.publisher_id || appID !== identity.app_id) throw new Error("Publisher and app identity do not match the observed GitHub repository");
}

export { repositoryIdentityJSONSchema } from "./repository-index.gen.js";
