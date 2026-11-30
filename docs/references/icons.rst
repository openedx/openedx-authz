.. _Authorization Icon Set:

Authorization Icon Set
######################

The ``icon`` field of permission categories, permissions, roles, and role extensions in the :ref:`Authorization Schema Reference` accepts only the identifiers listed on this page (:doc:`ADR 0039 </decisions/0039-authz-icon-set>`). The set is part of the extension API, so schema files from applications, plugins, and site operators use the same identifiers as the built-in files. Validation rejects any other value.

``openedx-authz`` owns these identifiers, and they do not depend on an icon library. The API returns the identifier as written, and each client decides which icon to draw for it. A client that has no icon for an identifier shows a default icon.

The same values are available in Python as ``openedx_authz.constants.icons.AUTHZ_ICONS``.

.. contents:: Contents
   :depth: 1
   :local:

Roles and permissions
*********************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``institution``
     - Institution or organization
   * - ``person``
     - A single user
   * - ``place``
     - Location
   * - ``add``
     - Add or create
   * - ``school``
     - School or course
   * - ``language``
     - Language or platform-wide
   * - ``library_books``
     - Content libraries
   * - ``remove_red_eye``
     - View-only access
   * - ``book_open``
     - Courses and course content
   * - ``edit_outline``
     - Edit, lighter variant
   * - ``edit``
     - Edit
   * - ``download_done``
     - Publish or finish content
   * - ``checklist``
     - Checklists
   * - ``spinner``
     - Loading or processing
   * - ``settings``
     - Settings
   * - ``description``
     - Document or details
   * - ``folder``
     - Folder or files
   * - ``delete``
     - Delete
   * - ``calendar``
     - Dates and schedules
   * - ``award``
     - Certificates and awards
   * - ``people``
     - Several users or a team
   * - ``tag``
     - Tags and taxonomies
   * - ``verified``
     - Verified or approved
   * - ``download``
     - Download
   * - ``arrow_downward``
     - Import
   * - ``arrow_upward``
     - Export
   * - ``draw_shapes``
     - Shapes and drawing. The built-in schema uses it for legacy role permissions
   * - ``program``
     - Programs
   * - ``text_snippet``
     - Text content
   * - ``auto_awesome_mosaic``
     - Grouped content or blocks

Navigation
**********

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``arrow_back``
     - Go back to the previous page/view
   * - ``arrow_forward``
     - Move forward, next step, "Continue" CTA
   * - ``chevron_left``
     - Pagination, carousels, collapse side panel
   * - ``chevron_right``
     - Pagination, breadcrumbs, navigable rows
   * - ``expand_more``
     - Open accordions, collapsible and outline sections
   * - ``expand_less``
     - Close accordions and expanded sections
   * - ``arrow_drop_down``
     - Dropdowns, selects and drop-down menus
   * - ``home``
     - Home / learner or Studio dashboard
   * - ``menu``
     - Hamburger menu in the mobile header
   * - ``more_vert``
     - Row or card action menu (kebab)
   * - ``more_horiz``
     - Secondary actions, breadcrumb overflow
   * - ``open_in_new``
     - External link / open in a new tab
   * - ``close``
     - Close modals, toasts, chips and panels
   * - ``drag_indicator``
     - Reorder items with drag & drop (outline, lists)
   * - ``logout``
     - Sign out
   * - ``arrow_drop_up``
     - Open state of dropdowns; ascending sort in tables
   * - ``unfold_more``
     - Sortable table column with no sort applied
   * - ``first_page``
     - Go to the first page in pagination
   * - ``last_page``
     - Go to the last page in pagination
   * - ``fullscreen``
     - View content or editor in full screen
   * - ``fullscreen_exit``
     - Exit full screen
   * - ``login``
     - Sign in

Actions
*******

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``add_circle_outline``
     - Add an item in lists or forms
   * - ``remove``
     - Remove item, decrement, collapse
   * - ``delete_outline``
     - Delete, lighter variant (table rows)
   * - ``content_copy``
     - Copy to clipboard / duplicate
   * - ``save``
     - Save changes
   * - ``search``
     - Global search, search fields, table filters
   * - ``check``
     - Confirm, select option, completed item
   * - ``refresh``
     - Reload data / retry
   * - ``link``
     - Insert or copy a link
   * - ``upload``
     - Upload files (Dropzone, assets, CSV)
   * - ``filter_list``
     - Open the filter panel in tables and lists
   * - ``sort``
     - Sort lists
   * - ``publish``
     - Publish content (Studio)
   * - ``visibility``
     - Show / preview / visible content
   * - ``visibility_off``
     - Hide / content hidden from learners; show password
   * - ``add_circle``
     - Add in prominent contexts (blocks, sections)
   * - ``remove_circle_outline``
     - Remove an item from a list or assignment
   * - ``undo``
     - Undo action in editors
   * - ``redo``
     - Redo action in editors
   * - ``share``
     - Share course, certificate or content
   * - ``tune``
     - Advanced filter or view settings
   * - ``print``
     - Print (certificates, progress, reports)
   * - ``send``
     - Send a message, invitation or bulk email
   * - ``archive``
     - Archive a course, library or item
   * - ``block``
     - Block / access denied

Status & feedback
*****************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``info``
     - Informational alerts
   * - ``info_outline``
     - Informational tooltips next to labels
   * - ``warning``
     - Warning alerts
   * - ``error``
     - Error alerts and validations
   * - ``error_outline``
     - Form error messages (lighter variant)
   * - ``check_circle``
     - Success, completed, active state
   * - ``cancel``
     - Failed, rejected, clear field
   * - ``help_outline``
     - Help / support in header and forms
   * - ``access_time``
     - Duration, estimated time, time of day
   * - ``check_circle_outline``
     - Completed, lighter variant
   * - ``help``
     - Prominent contextual help
   * - ``pending``
     - Pending state (requests, tasks in progress)
   * - ``hourglass_empty``
     - Waiting / processing in the background
   * - ``sync``
     - Syncing / sync with external systems
   * - ``schedule``
     - Scheduled, future release date
   * - ``alarm``
     - Reminders and deadlines

Users & access
**************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``account_circle``
     - Default avatar / user menu
   * - ``person_add``
     - Add user / invite a team member
   * - ``person_remove``
     - Remove a user from a role, team or course
   * - ``groups``
     - Teams, cohorts, learner groups
   * - ``manage_accounts``
     - Manage users and their permissions
   * - ``admin_panel_settings``
     - Administration / admin role
   * - ``lock``
     - Locked content, no permission, prerequisites
   * - ``lock_open``
     - Unlocked content / access granted
   * - ``email``
     - Email, contact, invitations
   * - ``supervisor_account``
     - Staff, instructors, supervisory roles
   * - ``security``
     - Security, access policies
   * - ``verified_user``
     - Verified user or identity
   * - ``key``
     - Credentials, API keys, permissions

Learning & content
******************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``assignment``
     - Assignments, problems and assessments
   * - ``quiz``
     - Exams and quizzes
   * - ``grading``
     - Grades, gradebook, grading policy
   * - ``assessment``
     - Performance reports and analytics
   * - ``article``
     - Pages, articles, text/HTML components
   * - ``videocam``
     - Video components
   * - ``play_circle``
     - Play video / start lesson
   * - ``forum``
     - Discussions and forums
   * - ``extension``
     - XBlocks, plugins and integrations (LTI)
   * - ``workspace_premium``
     - Certificates and credentials
   * - ``lms_book``
     - Reading unit in the course outline (LMS icon)
   * - ``lms_videocam``
     - Video unit in the course outline (LMS icon)
   * - ``lms_edit_square``
     - Problem/exercise unit in the outline (LMS icon)
   * - ``lms_completion_solid``
     - Completed unit in the outline (LMS icon)
   * - ``auto_stories``
     - Readings, study material
   * - ``book``
     - Textbooks
   * - ``play_arrow``
     - Play / resume course
   * - ``pause``
     - Pause playback
   * - ``question_answer``
     - Questions and answers in forums
   * - ``comment``
     - Comments
   * - ``notes``
     - Learner notes / annotations
   * - ``code``
     - Code components / raw HTML / editor
   * - ``translate``
     - Translations / video transcripts
   * - ``accessibility``
     - Accessibility options and statement

Files & data
************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``insert_drive_file``
     - Generic file / assets / Files & Uploads
   * - ``upload_file``
     - Upload a file (course import, user CSV)
   * - ``attach_file``
     - Attach a file
   * - ``image``
     - Images, image component, placeholder
   * - ``bar_chart``
     - Charts and statistics
   * - ``folder_open``
     - Open folder / file browser
   * - ``attachment``
     - Attached file, similar to ``attach_file``
   * - ``picture_as_pdf``
     - PDF document
   * - ``trending_up``
     - Progress, rising metrics
   * - ``insights``
     - Insights / course analytics

Views & layout
**************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``dashboard``
     - Main panel / dashboard
   * - ``grid_view``
     - Switch to grid view (cards)
   * - ``view_list``
     - Switch to list view
   * - ``list``
     - Simple lists / index

Communication
*************

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``notifications``
     - Notifications bell
   * - ``notifications_off``
     - Mute / turn off notifications
   * - ``announcement``
     - Course announcements and updates

General
*******

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - Identifier
     - Suggested use
   * - ``star``
     - Favorites, ratings (active state)
   * - ``star_border``
     - Favorites, ratings (inactive state)
   * - ``bookmark``
     - Content bookmarks (active state)
   * - ``bookmark_border``
     - Content bookmarks (inactive state)
   * - ``public``
     - Public visibility / open content
   * - ``bolt``
     - Quick actions, automations
   * - ``lightbulb``
     - Tips, suggestions, hints

Changing the set
****************

To add an identifier, add it to ``openedx_authz/constants/icons.py`` and to this page, then ask the admin console to map it to an icon. Removing or renaming an identifier breaks schema files that use it, so it is a breaking change to the extension API.
