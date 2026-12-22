# Inventory

    collectors/        how to get data from each kind of device
    raw/               what came back, one folder per device, never edited
    translators/       turns each kind of raw data into the shared tables
    schema.py          the shared tables
    build_database.py  reads raw/, writes database/inventory.db
    database/          the finished database, rebuilt every time

## Add a device
1. Run the collector for its type (or follow `collectors/cisco_ios.txt`).
2. Put its folder in `raw/`. The folder name becomes the device name.
3. Run `python build_database.py`.

To remove a device, delete its folder and run the build again.

## Add a new type of device
1. Save its raw output in `raw/<device name>/`.
2. Create `translators/<type>.py` with two functions:

   ```python
   def recognizes(folder):
       """True if these files came from this type of device."""
       return (folder / "some_file.txt").exists()

   def translate(folder):
       """Return ({what is missing: why}, {table name: [rows]})"""
       return {}, {"devices": [{"device_type": "firewall", "os_name": "..."}], "firewall_rules": []}
   ```
3. Use only tables and columns from `schema.py`. Skip any table that doesn't apply.
   If the device has something no other type has, add a table for it there.

## Keep it private
`raw/` and `database/` list accounts, open ports and firewall rules. `.gitignore` keeps them out of Git.
