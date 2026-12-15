# 2. Review a change and acknowledge it

You open the most urgent change, read what changed and why it is rated that way, and record your
decision.

**You need:** the operator or admin role to acknowledge. A viewer can follow steps 1 to 3.

## Step 1: Find the change

On the dashboard, the **Needs attention** list starts with the open critical and high changes.
Select **Review** on the first row.

![The dashboard with the critical change at the top of Needs attention and its Review button](../images/dashboard-1440-operator.png)

You can also open **Changes** in the sidebar and filter by severity or source:

![The change list: 50 changes per page, filtered and sorted from the bar above](../images/changes-1440.png)

## Step 2: Read what changed

The change page lists each changed item, grouped by object.

![A critical change on Portainer with three items: a registry's address changed, the sign-in method changed and a tag renamed](../images/change-detail-1440-full.png)

For each item read:

1. the severity badge and what happened, for example "Authentication method changed",
2. the rule that rated it, for example `portainer.settings.authentication_method`, under **Why is this rated ...?**,
3. **Before** and **After**, with the part that differs boxed.

A secret value, such as an API key, shows "secret changed" with two fingerprints. The value is
never stored. Equal fingerprints mean the same value.

The head says when the change was detected, between two check times. It does not say who made it;
find that in the system's own log.

## Step 3: Read the reason

Open **Why is this rated critical?** (or high, medium, low) under an item. It shows the rule's
reason. If a field changes all the time and does not matter to you, open **Mute this path**, give a
reason if you like, and select **Mute path**: the field is hidden from the change list. A critical
item cannot be muted.

## Step 4: Acknowledge

As an operator or admin, write what you decided in **Comment (optional)** on the right, for example
"Planned change, ticket NET-123", and select **Acknowledge change**.

![The change page for an operator: the Acknowledge card with the comment field and the Acknowledge change button, and the Notes card](../images/change-detail-1440-operator.png)

The page comes back with a notice, the change is marked acknowledged, and your name, the time and
the comment are listed under Acknowledgements. Acknowledging never changes the severity, and a
second acknowledgement is kept beside the first.

## Step 5: Add a note, if needed

Write in **Add a note** and select **Save note** for what you found or what to do next. A note
cannot be edited later.

A viewer sees the same page without the forms:

![The change page for a viewer: Acknowledge says that the viewer's role can view changes but not acknowledge them, and Notes that an operator or an admin writes them](../images/change-detail-1440-viewer.png)

**Previous:** [Sign in for the first time](01-first-sign-in.md).

**Next:** [Add a source](03-add-a-source.md).
