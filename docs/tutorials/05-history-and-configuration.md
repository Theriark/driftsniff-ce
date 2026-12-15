# 5. Read the history and the configuration of a source

You replay the changes of a month, see which readings driftsniff stored and look at the
configuration it holds now.

**You need:** any role.

## Step 1: Replay the month

Open **Sources** and select a source. Under **Change replay**, choose **30 days**. The summary
names the busiest day, the first change in the window and the number of critical items. If the
window is empty, choose 90 days.

Step through the days with **Previous day** and **Next day**, or drag the **Day** slider. The
matrix shows how many change items each resource type had per day; a ringed cell holds a critical
item. The panel under the matrix lists the chosen day by resource type and severity, and **Open the
changes of** that day leads to them.

![The change replay of a source page at 768 px, dark theme: the 7, 30 and 90 day choice, the summary, the day controls, the 3D view, the matrix and the chosen day's panel, with the address in About this source covered](../images/source-replay-768-dark.png)

With reduced motion on, the replay moves only when you step or drag. Turn the 3D view with
**Turn left**, **Turn right** or a drag; **Reset view** brings it back.

## Step 2: Open the history

Select the **History** tab of the source.

![The history of a source: readings newest first, the newest marked Current, with the system version and the stored size of each, and the legend of the marks](../images/history-1440.png)

Each row is a stored reading, newest first. driftsniff stores a reading only when the
configuration differs from the one before. **Current** is the reading shown under Configuration.
**Baseline** is where the comparison starts. **Changes found** links to the change a reading
produced.

## Step 3: Look at the configuration

Select the **Configuration** tab.

![The configuration of a source: the Resources rail and the Areas resource with its two objects](../images/configuration-1440.png)

1. Choose a resource in the **Resources** rail, for example **Areas**.
2. Each object is a card with its fields and values.
3. Type in **Search this resource** and select **Search** to find an object or a value.

Secret values are never stored. Where a field is a secret, its fingerprint is shown; it equals the
fingerprint a change of the same value shows.

**Previous:** [Add a user and make an API token](04-add-a-user.md).

**Back to:** [the tutorial index](README.md).
