from odoo import models, fields, api

class SaleOrder(models.Model):
    _inherit = 'sale.order'

    quick_note = fields.Html(string="Quick Note", help="Add an internal note or a specific note for this quotation/order.")
    quick_note_print = fields.Boolean(string="Print Note", default=False, help="If checked, this note will be printed on the PDF Quotation/Order.")
    use_template = fields.Boolean(string="Use Template?", default=False, help="Check to use a pre-defined template.")
    note_template_id = fields.Many2one('hex.note.template', string="Note Template", help="Select a template to automatically fill the note.")

    @api.onchange('note_template_id')
    def _onchange_note_template_id(self):
        if self.note_template_id:
            self.quick_note = self.note_template_id.render_template(self)

    def _prepare_invoice(self):
        invoice_vals = super(SaleOrder, self)._prepare_invoice()
        
        # Determine if we should copy the note
        should_copy = True
        if self.use_template and self.note_template_id:
             should_copy = self.note_template_id.auto_copy_to_invoice
             
        if should_copy:
            invoice_vals.update({
                'quick_note': self.quick_note,
                'quick_note_print': self.quick_note_print,
            })
        return invoice_vals

