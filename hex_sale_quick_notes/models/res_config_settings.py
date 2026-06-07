from odoo import models, fields

class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    group_hex_sale_quick_notes = fields.Boolean(
        string="Smart Sales Notes",
        implied_group='hex_sale_quick_notes.group_use_quick_notes',
        help="Enable the use of smart notes on sales orders."
    )
