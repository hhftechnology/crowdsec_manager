# UX laws, as rules we can check

Every screen lists the laws it uses: see [screens.md](screens.md), or "Design notes" in the wireframes.

| Law | What it says | Our rule | How a reviewer checks |
|---|---|---|---|
| Hick | More choices, slower decisions | One primary button per page. The usual choice is already picked | Count the primary buttons |
| Fitts | Big and near is fast | Targets are at least 32px, 44px on phones. The action sits beside the thing it acts on | Measure the smallest one |
| Jakob | People expect what they know | Search above, rows below, details at the side. Ctrl K searches | Would a new person ask how? |
| Miller | We hold few things at once | Menus of about seven items, grouped. Long forms in steps | Count per group |
| Doherty | Under 0.4 s feels instant | Lists come from our own database. Show the result first, undo if it fails | Measure it |
| Tesler | Someone must carry the complexity | We detect setup, proxy and addresses. People confirm | Could the program have known this? |
| Von Restorff | The different one is remembered | Strong colour only for what needs action | Squint: what stands out? |
| Serial position | First and last are remembered | Problems first. The most used menu items at the top | Read only the first and last |
| Goal gradient | Near the end we speed up | Steps show progress; the first is done already | Is the end visible? |
| Zeigarnik | Open tasks stay in mind | Setup can be left and continued from "Needs you" | Close it halfway and come back |
| Peak-end | We judge by the best moment and the end | Setup ends with a real test ban that works | What is the last screen? |
| Proximity, similarity | Near and alike belong together | Equal things look equal everywhere: an address always has the same menu | Compare three pages |
| Recognition over recall | Seeing beats remembering | Plain names first, technical name below | Any code to remember? |
| Progressive disclosure | Little first, more on request | Row, then panel, then raw line | Is the first view readable in 5 s? |
| Error prevention | Better than error messages | Your own address can't be banned. Files are tested before use | Try to break it |

## Undo or ask?
- Can it be undone? Do it and offer Undo for 10 s.
- Can't be undone, or cuts someone off? Ask once, name what happens, and let the button say it: "Delete backup", never "OK".

## Every page answers
1. Is anything wrong?
2. What can I do about it?
3. How old is what I see?

## Limits of this list
These laws help to choose, they don't prove a page is good. Before v3.0, five people who never saw the product try the ten jobs below without help.

1. Find out why an address was banned, and unban it.
2. Ban a range on two sites.
3. Allow your home address.
4. Add a blocklist from a link.
5. Send bans to Discord and test it.
6. Connect a new proxy.
7. Turn on a captcha.
8. Add a second server with a helper.
9. Undo a bad config change.
10. Update CrowdSec.
