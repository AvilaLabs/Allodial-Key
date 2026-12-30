#ifndef AMALGAMATED_BUILD
#include "../authority_pages.h"
#include "../button_events.h"
#include "../ui.h"
#include "jade_assert.h"

#include <stdio.h>

// One screen per page.  Reject is always available; the accept button only
// appears on the last page, so the user has stepped through every page first.
// On the last page the reject button starts selected, so accepting always
// takes a deliberate move.
// As in Jade's own signing flows, the page activities are freed together when
// the dashboard redisplays after the request.  (Freeing each page as soon as
// it is left races the GUI task's queued repaints of that page.)
typedef struct {
    gui_activity_t* act;
    gui_view_node_t* label;
    gui_view_node_t* item;
} names_t;

// How many there are with an arrow on each side, and below it the whole name, on as many lines as it takes
static gui_activity_t* make_names_activity(gui_view_node_t** at, gui_view_node_t** name)
{
    gui_activity_t* const act = gui_make_activity();
    gui_view_node_t* const parent = add_title_bar(act, "Names", NULL, 0, NULL);
    gui_view_node_t* vsplit;
    gui_make_vsplit(&vsplit, GUI_SPLIT_RELATIVE, 2, 30, 70);
    gui_set_parent(vsplit, parent);

    gui_view_node_t* bar;
    gui_make_fill(&bar, gui_get_highlight_color(), FILL_HIGHLIGHT, vsplit);
#ifdef CONFIG_DISPLAY_TOUCH_DIRECT
    gui_activity_set_touch_nav_area(act, bar);
#endif
    gui_view_node_t* hsplit;
    gui_make_hsplit(&hsplit, GUI_SPLIT_RELATIVE, 3, 10, 80, 10);
    gui_set_parent(hsplit, bar);

    gui_view_node_t* node;
    gui_make_text_font(&node, "H", TFT_WHITE, JADE_SYMBOLS_16x16_FONT);
    gui_set_align(node, GUI_ALIGN_RIGHT, GUI_ALIGN_MIDDLE);
    gui_set_parent(node, hsplit);
    gui_make_fill(&node, gui_get_highlight_color(), FILL_HIGHLIGHT, hsplit);
    gui_make_text(at, "", TFT_WHITE);
    gui_set_align(*at, GUI_ALIGN_CENTER, GUI_ALIGN_MIDDLE);
    gui_set_parent(*at, node);
    gui_make_text_font(&node, "I", TFT_WHITE, JADE_SYMBOLS_16x16_FONT);
    gui_set_align(node, GUI_ALIGN_LEFT, GUI_ALIGN_MIDDLE);
    gui_set_parent(node, hsplit);

    gui_make_fill(&node, TFT_BLACK, FILL_PLAIN, vsplit);
    gui_make_text(name, "", TFT_WHITE);
    gui_set_padding(*name, GUI_MARGIN_ALL_DIFFERENT, 8, 4, 0, 4);
    gui_set_align(*name, GUI_ALIGN_LEFT, GUI_ALIGN_TOP);
    gui_set_parent(*name, node);
    return act;
}

// The names, one at a time on one screen that stays: there can be too many to keep a page for each.  A click goes back
static void show_names(const auth_many_t* many, names_t* const names)
{
    if (!names->act) { // made once, however often somebody looks: nothing is freed before the request is over
        names->act = make_names_activity(&names->label, &names->item);
    }
    for (size_t i = 0, drawn = 0;;) {
        char at[20], name[64];
        const int ret = snprintf(at, sizeof(at), "%u of %u", (unsigned)(i + 1), (unsigned)many->names);
        JADE_ASSERT(ret > 0 && (size_t)ret < sizeof(at));
        many->name_at(many->ctx, i, name, sizeof(name));
        gui_update_text(names->label, at);
        gui_update_text(names->item, name);
        if (!drawn++) {
            gui_set_current_activity(names->act);
        }
        int32_t ev_id = 0;
        while (!gui_activity_wait_event(names->act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
        }
        if (ev_id == GUI_WHEEL_LEFT_EVENT) {
            i = i ? i - 1 : many->names - 1u;
        } else if (ev_id == GUI_WHEEL_RIGHT_EVENT) {
            i = (i + 1) % many->names;
        } else if (ev_id == gui_get_click_event()) {
            return;
        }
    }
}

// many: the names can be looked through from this page
static bool show_page(const char* title, const char* body, const bool last, const bool careful, const auth_many_t* many)
{
    // Reject is a plain "X", not Jade's back arrow: there is no going back a
    // page, and an arrow would invite a press meant as "previous page"
    btn_data_t hdrbtns[] = { { .txt = "X", .font = GUI_DEFAULT_FONT, .ev_id = BTN_AUTH_REJECT },
        { .txt = ">", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_AUTH_NEXT } };
    if (last) {
        hdrbtns[1].txt = "S";
        hdrbtns[1].font = VARIOUS_SYMBOLS_FONT;
        hdrbtns[1].ev_id = BTN_AUTH_ACCEPT;
    }

    btn_data_t ftrbtn = { .txt = "Names", .font = GUI_DEFAULT_FONT, .ev_id = BTN_AUTH_NAMES };
    const char* message[] = { body };
    gui_activity_t* const act = make_show_message_activity(message, 1, title, hdrbtns, 2, many ? &ftrbtn : NULL, many ? 1 : 0);
    gui_set_activity_initial_selection(hdrbtns[last || careful ? 0 : 1].btn);
    gui_set_current_activity(act);

    names_t names = { 0 };
    const int32_t ci_default = last ? BTN_AUTH_ACCEPT : BTN_AUTH_NEXT;
    while (true) {
        const int32_t ev_id = gui_activity_wait_button(act, ci_default);
        if (ev_id == BTN_AUTH_REJECT) {
            return false;
        }
        if (many && ev_id == BTN_AUTH_NAMES) {
            show_names(many, &names);
            gui_set_current_activity(act);
        } else if (ev_id == (last ? BTN_AUTH_ACCEPT : BTN_AUTH_NEXT)) {
            return true;
        }
    }
}

static bool numbered_title(const char* title, const size_t i, const size_t n, char* out, const size_t out_len)
{
    const int ret = snprintf(out, out_len, "%s %u/%u", title, (unsigned)(i + 1), (unsigned)n);
    return ret > 0 && (size_t)ret < out_len;
}

// Every page of a request, in order.  The caller must have checked
// auth_pages_count() > 0.  True only if the user accepted on the last page.
bool show_authority_request_activity(const auth_request_t* req)
{
    JADE_ASSERT(req);
    const size_t n = auth_pages_count(req);
    JADE_ASSERT(n >= 2);
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1];
        char body[AUTH_PAGE_BODY_MAX + 1];
        char numbered[AUTH_PAGE_TITLE_MAX + 12];
        JADE_ASSERT(auth_page(req, i, title, sizeof(title), body, sizeof(body)));
        JADE_ASSERT(numbered_title(title, i, n, numbered, sizeof(numbered)));
        const bool last = i + 1 == n;
        if (!show_page(numbered, body, last, i < auth_pages_careful(req), last && req->kind == AUTH_REQ_MANY ? req->many : NULL)) {
            return false;
        }
    }
    return true;
}
#endif // AMALGAMATED_BUILD
