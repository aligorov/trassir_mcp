# -*- coding: utf-8 -*-
"""
<parameters>
  <company>trassir_mcp</company>
  <title>Channel metadata</title>
  <version>1.0</version>
  <parameter>
    <type>string</type>
    <id>target_guid</id>
    <name>Test channel GUID</name>
    <value></value>
  </parameter>
</parameters>
"""

# These functions and the target_guid parameter are supplied by the TRASSIR editor.
def show_channel_info(guid):
    if not guid:
        message("Enter the test channel GUID in the script parameters.")
        return
    matches = [row for row in objects_list("Channel") if row[1] == guid]
    if len(matches) != 1:
        message("Expected one matching channel. Visible matches: %d" % len(matches))
        return

    name, channel_guid, class_name, parent_guid = matches[0]
    message(name)
    message("GUID: %s; class: %s; parent GUID: %s" % (channel_guid, class_name, parent_guid))


show_channel_info(target_guid.strip())
