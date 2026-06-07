{
    'name': 'Smart Notes & Templates: Sales, Purchases & Invoices (Dynamic Variables)',
    'version': '1.2.1',
    'category': 'Sales/Sales',
    'summary': 'Professional PDF Notes with Dynamic Templates & Variables. Auto-Copy Sales Notes to Invoices. Separate Internal/External Comments. Supports Odoo 17, 18, 19.',
    'description': """
Smart Notes: The Ultimate Communication Suite
=============================================

Take full control of your business communication with **Smart Notes**. 
Forget simple text fields—this module empowers you with a robust **Template Engine** featuring **Dynamic Variables** (Jinja2), allowing you to standardize and automate your messages across Sales, Purchases, and Accounting.

**Top Ranked Features:**
------------------------
*   **🚀 Dynamic Note Templates**: Create a library of reusable notes (e.g., "Delivery Terms", "Payment Instructions").
*   **🧠 Smart Variables**: Use placeholders like `{{ object.partner_id.name }}` or `{{ object.amount_total }}` to auto-fill real data.
*   **🔄 Auto-Copy Intelligence**: Configure templates to automatically propagate from Sales Orders to Invoices/Bills.
*   **🖨️ Dual-Mode Visibility**: Toggle "Print Note" to switch between **Public Messages** (for PDF reports) and **Private Internal Notes** (backend only).
*   **📂 Multi-Module Support**: Works seamlessly with **Sales**, **Purchase**, and **Invoicing**.

**Keywords**:
notes, templates, variables, dynamic text, sales instructions, invoice comments, purchase order notes, pdf report, internal notes, sale_management, account, smart notes, communication, workflow, automation.
    """,
    'author': 'Hexalian LLC',
    'website': 'https://hexalian.com',
    'license': 'LGPL-3',
    'depends': ['sale_management', 'account', 'purchase', 'mail'],
    'data': [
        'security/security.xml',
        'security/ir.model.access.csv',
        'views/res_config_settings_view.xml',
        'views/sale_order_view.xml',
        'views/account_move_view.xml',
        'views/purchase_order_view.xml',
        'views/note_template_view.xml',
        'report/sale_report_templates.xml',
        'report/account_report_templates.xml',
        'report/purchase_report_templates.xml',
    ],
    'images': ['static/description/image.png'],
    'installable': True,
    'application': False,
    'auto_install': False,
}
