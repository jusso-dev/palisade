# Palisade Console — Australian English (en-AU, source locale)

app-name = Palisade
app-skip-to-content = Skip to main content

# Navigation groups & items
nav-menu = Menu
nav-dashboard = Dashboard
nav-computers-group = Computers
nav-computers = All Computers
nav-groups = Groups
nav-assignment-rules = Assignment Rules
nav-enrolment = Enrol Computers
nav-policies-group = Policies
nav-policies = All Policies
nav-rule-groups = Rule Groups
nav-blocklists = Blocklists
nav-messages = Messages
nav-deployments = Deployments
nav-files-group = Files & Catalogue
nav-catalogue = Catalogue
nav-files = Files
nav-publishers = Certificates & Publishers
nav-applications = Applications
nav-osquery = Live Queries
nav-events-group = Events
nav-executions = Executions
nav-admin-audit = Admin Audit
nav-saved-searches = Saved Searches
nav-approvals-group = Approvals
nav-requests = Requests
nav-exceptions = Exceptions & Overrides
nav-overrides = Override Codes
nav-self-service = Self-Service Catalogue
nav-reports = Reports
nav-settings = Settings

# Top bar & banners
topbar-search-placeholder = Search computers, hashes, policies, requests… (/)
topbar-tenant-switcher = Active tenant
topbar-pending-deploys = Pending deploys
topbar-pending-approvals = Pending approvals
topbar-notifications = Notifications
topbar-shortcuts-help = Keyboard shortcuts (?)
topbar-sign-out = Sign out
banner-impersonating = Viewing as tenant: { $tenant } (Impersonation active)
banner-lockdown-active = Emergency lockdown active across managed computers

# Authentication & MFA
auth-sign-in-title = Sign in to { $product }
auth-username = Username or email
auth-password = Password
auth-totp-code = Authenticator code (6 digits)
auth-sign-in-button = Sign in
auth-sso-oidc = Sign in with OIDC SSO
auth-sso-saml = Sign in with SAML 2.0
auth-banner-ack = I acknowledge and accept this security notice
auth-mfa-enrol-title = Enrol multi-factor authenticator
auth-mfa-scan-qr = Scan this QR code with your authenticator app or enter the setup key manually.
auth-step-up-title = Re-authentication required
auth-step-up-desc = Confirm your authenticator code to complete this sensitive action.

# Dashboard
dashboard-title = Fleet Overview
dashboard-coverage-title = Enforcement Coverage
dashboard-coverage-gaps = Coverage Gaps
dashboard-activity-title = Execution Activity
dashboard-workflow-title = Workflow & SLA
dashboard-deploy-title = Deployments & Content Versions
dashboard-health-title = Server Health

# Reports (#214)
reports-executive-title = Executive Summary
reports-readiness-title = Enforcement Readiness
reports-agents-title = Agent & Fleet Health
reports-e8-title = Essential Eight Posture

# Computers
computers-title = Managed Computers
computers-bulk-actions = Bulk actions
computers-groups-title = Computer Groups
computers-assignment-title = Dynamic Assignment Rules

# Policies
policies-title = Policies
policies-editor-title = Policy Editor
policies-tester-title = Side-by-Side Policy Tester
policies-history-title = Revision History & Diff
policies-rule-groups-title = Reusable Rule Groups
policies-blocklists-title = Content Blocklists
policies-deployments-title = Staged Deployments
policies-messages-title = Message & Dialog Designer

# Files & Catalogue
files-title = Files & Catalogue
osquery-title = Live Queries (osquery companion)
files-publishers-title = Certificates & Publishers
files-applications-title = Applications

# Events
events-title = Execution Events
events-audit-title = Tamper-Evident Admin Audit
events-saved-title = Saved Searches
events-redacted-cmdline = Command line redacted (requires event.view_command_line)

# Approvals
approvals-title = Approval Requests
approvals-workbench-title = Approver Research Workbench
approvals-challenge-title = Challenge / Response Codes
approvals-exceptions-title = Exceptions & Overrides

# Settings
settings-title = Console & Tenant Settings
settings-branding-title = Branding & Localisation
settings-privacy-title = Privacy & Retention
settings-health-title = Server Health

# Pluralised & common status strings
blocked-count = { $count ->
    [one] Blocked { $count } time
   *[other] Blocked { $count } times
}
computers-count = { $count ->
    [one] { $count } computer
   *[other] { $count } computers
}
status-enforced = Enforced
status-audit = Audit
status-disabled = Disabled
status-redacted = Redacted
action-save = Save
action-cancel = Cancel
action-confirm = Confirm
action-export = Export
action-rollback = Roll back
