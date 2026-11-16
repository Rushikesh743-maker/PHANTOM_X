import React, { useState } from "react";
import { Link } from "react-router-dom";
import { Mail, MessageSquare, Send, CheckCircle2, AlertTriangle, ShieldCheck } from "lucide-react";
import { SEOHead } from "../../components/common/SEOHead";
import { SITE_CONFIG } from "../../config/site";

export const ContactPage: React.FC = () => {
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState("");
  const [submitted, setSubmitted] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitted(true);
  };

  return (
    <>
      <SEOHead
        title="Contact & Inquiries | PHANTOM-X"
        description="Contact the PHANTOM-X cybersecurity team for technical inquiries, architecture briefings, or deployment questions."
        canonicalPath="/contact"
        structuredData={{
          "@context": "https://schema.org",
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Home", "item": "https://phantom-x.security/" },
            { "@type": "ListItem", "position": 2, "name": "Contact", "item": "https://phantom-x.security/contact" }
          ]
        }}
      />

      <div className="max-w-4xl mx-auto px-6 py-12 space-y-12 font-mono">
        {/* Breadcrumb */}
        <nav aria-label="Breadcrumb" className="text-xs text-slate-500 flex items-center gap-2">
          <Link to="/" className="hover:text-slate-300">Home</Link>
          <span>/</span>
          <span className="text-emerald-400">Contact</span>
        </nav>

        {/* Header with single H1 */}
        <div className="space-y-4">
          <div className="inline-flex items-center gap-2 px-2.5 py-0.5 rounded bg-emerald-500/10 text-emerald-400 text-xs">
            <Mail className="w-3.5 h-3.5" />
            <span>COMMUNICATIONS // TECHNICAL INQUIRIES</span>
          </div>
          <h1 className="text-3xl sm:text-4xl font-extrabold text-slate-100 tracking-tight">
            Get in Touch with the PHANTOM-X Team
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed max-w-2xl">
            Whether you have questions about our autonomous agent swarm, on-premises deployment,
            or deterministic safety guardrails, our security engineering team is here to assist.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
          {/* Contact Details */}
          <div className="space-y-6">
            <div className="cyber-card rounded-lg p-5 space-y-3">
              <span className="text-xs text-slate-500 block">SECURITY INQUIRIES</span>
              <div className="text-sm font-bold text-slate-200 break-all">{SITE_CONFIG.contactEmail}</div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Direct channel for enterprise pilot inquiries, security architecture discussions, and vulnerability disclosures.
              </p>
            </div>

            <div className="cyber-card rounded-lg p-5 space-y-3">
              <span className="text-xs text-slate-500 block">RESPONSIBLE DISCLOSURE</span>
              <p className="text-xs text-slate-400 leading-relaxed">
                If you have identified an issue within the PHANTOM-X codebase or infrastructure, please contact us directly.
              </p>
            </div>
          </div>

          {/* Form */}
          <div className="md:col-span-2">
            <div className="cyber-card rounded-xl p-6 md:p-8 space-y-6">
              {submitted ? (
                <div className="p-6 rounded-lg bg-emerald-950/30 border border-emerald-500/30 text-center space-y-3">
                  <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
                  <h2 className="text-base font-bold text-slate-100">Message Dispatched</h2>
                  <p className="text-xs text-slate-300 max-w-md mx-auto">
                    Thank you for reaching out. A security engineer from our platform team will review your inquiry.
                  </p>
                </div>
              ) : (
                <form onSubmit={handleSubmit} className="space-y-4">
                  <h2 className="text-base font-bold text-slate-100 mb-2">Send an Inquiry</h2>

                  <div>
                    <label className="block text-xs text-slate-400 mb-1">YOUR NAME *</label>
                    <input
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Jane Doe"
                      className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div>
                    <label className="block text-xs text-slate-400 mb-1">BUSINESS EMAIL *</label>
                    <input
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="jane@company.com"
                      className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>

                  <div>
                    <label className="block text-xs text-slate-400 mb-1">INQUIRY / MESSAGE *</label>
                    <textarea
                      required
                      rows={5}
                      value={message}
                      onChange={(e) => setMessage(e.target.value)}
                      placeholder="Describe your security testing requirements, target environment, or questions..."
                      className="w-full px-3 py-2 bg-phantom-950 border border-slate-800 rounded text-xs text-slate-100 focus:outline-none focus:border-cyan-500 resize-none"
                    />
                  </div>

                  <button
                    type="submit"
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold uppercase transition-all glow-emerald"
                  >
                    <Send className="w-3.5 h-3.5" />
                    <span>Send Message</span>
                  </button>
                </form>
              )}
            </div>
          </div>
        </div>
      </div>
    </>
  );
};

export default ContactPage;
