from odoo import models, fields, api, _

class HexNoteTemplate(models.Model):
    _name = 'hex.note.template'
    _description = 'Smart Note Template'
    _inherit = ['mail.render.mixin']

    name = fields.Char(string='Template Name', required=True)
    body = fields.Html(string='Content', required=True, translate=True, help="Text to insert. You can use Jinja2 placeholders like {{ object.name }}")
    auto_copy_to_invoice = fields.Boolean(string="Auto-copy to Invoice/Bill", default=True, help="If checked, this note will be automatically copied when creating an Invoice/Bill.")

    def render_template(self, record):
        """ Render the template for a specific record using mail.render.mixin """
        self.ensure_one()
        if not record or not self.body:
            return ''
            
        # Odoo 17 mail.render.mixin logic
        try:
            rendered_content = self._render_template(
                self.body,
                record._name,
                [record.id],
                engine='inline_template'
            )[record.id]
            return rendered_content
        except Exception as e:
            return self.body # Fallback if rendering fails
