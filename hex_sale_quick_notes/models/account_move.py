from odoo import models, fields, api

class AccountMove(models.Model):
    _inherit = 'account.move'

    quick_note = fields.Html(string="Smart Note", help="Add an internal note or a specific note for this invoice.")
    quick_note_print = fields.Boolean(string="Print Note", default=False, help="If checked, this note will be printed on the PDF Invoice.")
    use_template = fields.Boolean(string="Use Template?", default=False, help="Check to use a pre-defined template.")
    note_template_id = fields.Many2one('hex.note.template', string="Note Template", help="Select a template to automatically fill the note.")

    @api.onchange('note_template_id')
    def _onchange_note_template_id(self):
        if self.note_template_id:
            self.quick_note = self.note_template_id.render_template(self)
