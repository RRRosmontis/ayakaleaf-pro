import Settings from '@overleaf/settings'
import { z } from '../../../../app/src/infrastructure/Validation.mjs'
import { RateLimiter } from '../../../../app/src/infrastructure/RateLimiter.mjs'
import AuthorizationManager from '../../../../app/src/Features/Authorization/AuthorizationManager.mjs'
import EditorController from '../../../../app/src/Features/Editor/EditorController.mjs'
import ProjectGetter from '../../../../app/src/Features/Project/ProjectGetter.mjs'
import ProjectHelper from '../../../../app/src/Features/Project/ProjectHelper.mjs'
import ProjectCreationHandler from '../../../../app/src/Features/Project/ProjectCreationHandler.mjs'
import ProjectAuditLogHandler from '../../../../app/src/Features/Project/ProjectAuditLogHandler.mjs'
import ProjectDeleter from '../../../../app/src/Features/Project/ProjectDeleter.mjs'
import { rateLimit, text } from './McpUtils.mjs'

const auth = AuthorizationManager.promises
const id = z.string().regex(/^[a-f0-9]{24}$/).describe('Exact projectId from list_projects or search_projects.')
const name = z.string().trim().min(1).max(150)
const pageArgs = {
  status: z.enum(['active', 'archived', 'trashed', 'all']).default('active'),
  page: z.number().int().min(1).max(1000000).default(1),
  pageSize: z.number().int().min(1).max(100).default(20),
}
const roles = { owned: 'owner', readAndWrite: 'readAndWrite', review: 'review', readOnly: 'readOnly', tokenReadAndWrite: 'readAndWrite', tokenReadOnly: 'readOnly' }
const limits = Object.fromEntries(Object.entries({
  list_projects: 60, search_projects: 60, get_project: 120, create_project: 6,
  rename_project: 20, trash_project: 20, untrash_project: 20,
}).map(([key, points]) => [key, new RateLimiter('mcp-account-' + key.replaceAll('_', '-'), { points, duration: 60 })]))
const unavailable = 'Project not found or unavailable'

async function requireRead(userId, projectId) {
  const ok = await auth.canUserReadProject(userId, projectId).catch(err => {
    if (err.name === 'NotFoundError' || err.statusCode === 404) return false
    throw err
  })
  if (!ok) throw new Error(unavailable)
}

function summary(p, userId, role) {
  const projectId = p._id.toString()
  const status = ProjectHelper.isArchived(p, userId) ? 'archived'
    : ProjectHelper.isTrashed(p, userId) ? 'trashed' : 'active'
  return { projectId, name: p.name, role, status, lastUpdated: p.lastUpdated || null,
    url: `${Settings.siteUrl}/project/${projectId}` }
}

async function projects(userId, { status, page, pageSize, query = '' }) {
  const groups = await ProjectGetter.promises.findAllUsersProjects(userId, 'name lastUpdated archived trashed owner_ref publicAccesLevel')
  const rows = new Map()
  const term = query.toLowerCase()
  for (const [group, role] of Object.entries(roles)) {
    for (const p of groups[group] || []) {
      const item = summary(p, userId, role)
      if (status !== 'all' && item.status !== status) continue
      if (!item.name.toLowerCase().includes(term)) continue
      if (!rows.has(item.projectId)) rows.set(item.projectId, item)
    }
  }
  const sorted = [...rows.values()].sort((a,b) => new Date(b.lastUpdated) - new Date(a.lastUpdated) || a.projectId.localeCompare(b.projectId))
  const offset = (page - 1) * pageSize
  return { items: sorted.slice(offset, offset + pageSize), total: sorted.length, page, pageSize }
}

async function details(userId, projectId) {
  await requireRead(userId, projectId)
  const p = await ProjectGetter.promises.getProject(projectId, { name: 1, owner_ref: 1, lastUpdated: 1, archived: 1, trashed: 1 })
  if (!p) throw new Error(unavailable)
  const role = await auth.getPrivilegeLevelForProject(userId, projectId, null, { ignoreSiteAdmin: true })
  if (!role) throw new Error(unavailable)
  const [write, review, settings, rename] = await Promise.all([
    auth.canUserWriteProjectContent(userId, projectId),
    auth.canUserWriteOrReviewProjectContent(userId, projectId),
    auth.canUserWriteProjectSettings(userId, projectId),
    p.owner_ref.toString() === userId && auth.canUserRenameProject(userId, projectId),
  ])
  return { ...summary(p, userId, role), permissions: { read: true, write, review, settings, rename } }
}

export function registerAccountTools(server, userId, ip, build) {
  const register = (key, description, inputSchema, run) => {
    server.registerTool(key, { description, inputSchema },
      rateLimit(limits[key], userId, async args => text(await run(args))))
  }
  register('list_projects', 'List my projects and collaborations. Defaults to active; use status all to include archived and trashed.', pageArgs, args => projects(userId, args))
  register('search_projects', 'Literal substring search by name. Do not guess among duplicate names.',
    { ...pageArgs, query: z.string().trim().min(1).max(250) }, args => projects(userId, args))
  register('get_project', 'Read project metadata and my permissions.', { projectId: id }, args => details(userId, args.projectId))
  register('create_project', 'Create a project only on request. Check for duplicates before retrying.',
    { name, template: z.enum(['basic', 'example']).default('basic') }, async args => {
      const create = ProjectCreationHandler.promises
      const p = args.template === 'example' ? await create.createExampleProject(userId, args.name)
        : await create.createBasicProject(userId, args.name)
      ProjectAuditLogHandler.addEntryIfManagedInBackground(p._id, 'project-created', p.owner_ref, ip)
      return summary(p, userId, 'owner')
    })
  register('rename_project', 'Rename an owned project only on request.', { projectId: id, name }, async args => {
    const p = await details(userId, args.projectId)
    if (!p.permissions.rename) throw new Error('Only the owner may rename the project')
    await EditorController.promises.renameProject(args.projectId, args.name)
    return details(userId, args.projectId)
  })
  register('trash_project', 'Move to my trash only, never permanently delete. Requires exact current name and explicit request.',
    { projectId: id, confirmName: z.string().min(1) }, async args => {
      const p = await details(userId, args.projectId)
      if (p.name !== args.confirmName) throw new Error('Project name does not match')
      if (p.status !== 'trashed') await ProjectDeleter.promises.trashProject(args.projectId, userId)
      return details(userId, args.projectId)
    })
  register('untrash_project', 'Restore from my trash on explicit request.', { projectId: id }, async args => {
    const p = await details(userId, args.projectId)
    if (p.status === 'trashed') await ProjectDeleter.promises.untrashProject(args.projectId, userId)
    return details(userId, args.projectId)
  })

  // Only read static schemas at registration. Bind the real ID per call, never per connection.
  const definitions = build({ userId, ip, projectId: undefined })
  for (const [key, definition] of Object.entries(definitions)) {
    const { handler, rateLimiter, inputSchema, ...config } = definition
    const schema = { projectId: id, ...inputSchema }
    server.registerTool(key, { ...config, inputSchema: schema }, async ({ projectId, ...args }, extra) => {
      await requireRead(userId, projectId)
      const tool = build({ userId, ip, projectId })[key]
      if (!tool) throw new Error('Tool not available')
      const run = rateLimit(tool.rateLimiter, `${projectId}:${userId}`, tool.handler)
      return inputSchema ? run(args, extra) : run(extra)
    })
  }
}
