# -*- coding: utf-8 -*-
from odoo import api, fields, models


class ResConfigSettings(models.TransientModel):
    _inherit = 'res.config.settings'

    enable_margin_analyzer = fields.Boolean(
        string='Enable Margin Analyzer',
        config_parameter='hex_sale_margin_analyzer.enable_margin_analyzer',
        help='Enable real-time profit margin visibility on Sales Orders'
    )

    @api.model
    def get_values(self):
        res = super(ResConfigSettings, self).get_values()
        ICP = self.env['ir.config_parameter'].sudo()
        # Explicitly handle boolean conversion from string parameter
        enable_margin = ICP.get_param('hex_sale_margin_analyzer.enable_margin_analyzer', default='True')
        res['enable_margin_analyzer'] = (enable_margin == 'True')
        return res

    def set_values(self):
        super(ResConfigSettings, self).set_values()
        ICP = self.env['ir.config_parameter'].sudo()
        # Explicitly save as string "True" or "False"
        ICP.set_param('hex_sale_margin_analyzer.enable_margin_analyzer', str(self.enable_margin_analyzer))
        
        # Handle group membership
        group_visible = self.env.ref('hex_sale_margin_analyzer.group_margin_visible')
        group_user = self.env.ref('base.group_user')
        if self.enable_margin_analyzer:
            group_user.write({'implied_ids': [(4, group_visible.id)]})
        else:
            group_user.write({'implied_ids': [(3, group_visible.id)]})

    
    margin_healthy_threshold = fields.Float(
        string='Healthy Margin (%)',
        config_parameter='hex_sale_margin_analyzer.margin_healthy_threshold',
        default=0.30,
        help='Orders above this margin percentage are marked as healthy (green)'
    )
    
    margin_warning_threshold = fields.Float(
        string='Warning Margin (%)',
        config_parameter='hex_sale_margin_analyzer.margin_warning_threshold',
        default=0.15,
        help='Orders below healthy but above this threshold get a warning (yellow)'
    )
    
    show_cost_to_salespeople = fields.Boolean(
        string='Show Costs to Sales Team',
        config_parameter='hex_sale_margin_analyzer.show_cost_to_salespeople',
        implied_group='hex_sale_margin_analyzer.group_margin_cost_visibility',
        help='Allow salespeople to see product costs (managers always see costs)'
    )
