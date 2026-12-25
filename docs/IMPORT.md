# Importing a spreadsheet

**Data → Import → Import a spreadsheet** brings in an organisation's own register — an application list, a server inventory, a contracts sheet — in whatever layout it already has. You map each column onto Taisclann's fields, check a preview, and the rows go to the **review queue**: nothing reaches the register until someone approves it.

It needs the *review discovery* permission (`ingest:review`); adding new fields also needs *manage the metamodel* (`metamodel:manage`).

## The steps

1. **File.** An Excel workbook (`.xlsx`) or a CSV file, up to 15 MB, or rows pasted straight from a spreadsheet. Excel dates and numbers are read as dates and numbers, whatever their display format. Older `.xls` files need saving as `.xlsx` first.
2. **Sheet and type.** Pick the worksheet and the row that holds the headings: Taisclann finds it even below a title or a blank row, and you can click another row to change it. Then choose what each row is (application, server, licence…).
3. **Columns.** Each column gets a suggestion, with its first values beside it:
   - **An existing field**, when the heading is the field's name or a usual word for it (*App Owner* → Business owner, *Supplier* → Vendor, *Go-live* → a date field of that name).
   - **A new field**, shaped like the values: dates, numbers, yes or no, a choice list (a few values repeated), tags (lists separated by semicolons) or text. It is added to the type's metamodel, in a group called *Imported*, when you send the import.
   - **A relationship**, when the heading names another type (*Servers*, *Departments*): each row is linked to the fact sheets named in it, separated by semicolons, commas, bars or new lines. They are matched by name; names not in the register are proposed as new fact sheets alongside the rows.
   - **Leave out**, for columns that are nearly always empty, or that you don't want.

   One column must be the name, and each field can be filled by one column only.
4. **Values.** For columns that fill a choice list, translate the sheet's words onto the list's choices: *High* → C1 Business critical. High, medium and low are suggested onto the first, middle and last choices; anything you don't map is kept as written, and the preview points it out.
5. **Matching.** The column that identifies a row: something that never changes, such as an ID, lets a later file update the same items even after a rename (the name is used if you choose nothing). Choose the columns used to find fact sheets already in the register; the name is always tried last. Tick **Each file is the full list** if rows missing from a later file mean the item has gone: those are then flagged as no longer seen.
6. **Preview.** How many rows would create fact sheets, change existing ones, change nothing or be left out (a row with no key); how many related fact sheets are already in the register; and every value that won't read, row by row — a date such as *not known* (kept as written), a number such as *about 900* (left out), a word that isn't one of a choice list's options. Nothing has changed yet.

**Send to the review queue** adds any new fields, saves the import, and reads the file. **Review the rows** opens the queue with just this import's rows.

## Next month's file

The import is saved as a discovery connection (a *Spreadsheet or file* connection that carries the column mapping). When you import a file whose columns mostly match an earlier import, the wizard says so and offers **Use its mapping**: the same mapping is suggested, you can still change it, and sending it updates the earlier import. As with any discovery source, rows approved before are kept up to date from the new file, except fields that people have changed since, which wait in the queue as changes to review; new rows wait for approval.

The same connection can instead read the file from a folder on a collector on every run (**Discovery → Connections →** the import **→ Edit**, *Where is the file?*: folder), for a register another system exports on a schedule. The mapping stays as the wizard saved it; to change it, import a copy of the file through the wizard again.

## What is checked

- The file is read on the server with limits on size, rows (100,000), columns (500) and unpacked size, so a damaged or hostile workbook can't exhaust memory. Formulas are read as their last calculated values; macros are never run.
- Headings with any characters work: braces, bars and dots in a heading don't affect the mapping.
- Each import is a discovery source with its own provenance: approved values show where they came from, and values people set later are never overwritten without review.

## API

The wizard uses three endpoints, which change nothing (all `POST`, with `fileName` and `content`: the file's text, or `base64:` followed by its bytes for Excel):

| Endpoint | Returns |
| --- | --- |
| `/api/imports/inspect` | The sheets, their first 25 rows, the header row that looks right, and earlier imports whose columns match |
| `/api/imports/columns` | For a sheet, header row and type: each column's values, what they look like, and a suggested mapping; with `plan`, an earlier import's mapping reused |
| `/api/imports/preview` | For a `plan`: counts, related fact sheets, a sample of rows and the values that won't read |

The plan is then saved as the `importPlan` setting of a `file` connection (`POST /api/connections`, `"managed": "server"`), as listed in [API.md](API.md).
